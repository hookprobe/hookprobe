// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Device-pinned policy trust anchor (ADR 0049 D1 TOFU, audit 2026-11-10 §2.1 #1).
//!
//! The operator key that authorises POLICY.TXT and every signed pack is compiled into the image by the
//! factory. Without a pin, whoever builds the NEXT image (an OS update) could replace that key and with it
//! the customer's firewall. Here the first key a device sees is PINNED in the DataVolume `Header` region,
//! and from then on the pinned key is the one every verifier uses:
//!
//! | pinned | image key | effective key | action |
//! |---|---|---|---|
//! | none | K | K | pin K (trust on first use) |
//! | none | none | none | standalone device (unsigned files accepted, ADR 0049 D1) |
//! | K | K | K | keep |
//! | K | J ≠ K | **K** | keep K, report the conflict — the image's key is ignored |
//! | K | none | **K** | keep K — never a downgrade to unsigned |
//!
//! ADR 0058 D3 (operator 2026-11-10, rule 3): the OWNER's public key is enrolled at initial provisioning and from
//! then on verifies the owner's CONFIGURATION files (WAN.TXT, WIFI.TXT, POLICY.TXT); the vendor key above keeps
//! verifying vendor content packs (blocklist, IOC, rules, OUI, devices). Enrollment is one-shot (owner session +
//! re-authentication + proof of possession: a signature by the new key over `HQENR1 ‖ key`); after it only a
//! rotation signed by the enrolled owner key (`HQROT1 ‖ new key ‖ generation`, generation strictly increasing)
//! replaces it. The private key never reaches the device. A factory reflash rewrites the DataVolume and so resets
//! both pins (physical access = the owner's own action).
//!
//! The record also carries the POLICY generation floor: max(compiled floor, persisted floor), raised
//! whenever a newer signed policy is accepted, so an older signed POLICY.TXT cannot come back after a
//! reboot or an image update.
//!
//! Storage: two sectors written alternately (`seq` decides; a torn write leaves the older one), each
//! `HQANCH2\0 | seq | flags | key[32] | policy_floor | owner[32] | owner_gen | sha256(all of the above)`
//! (`HQANCH1` records — no owner fields — still decode).

use hal::BlockDev;

/// The record with a MAC of this device, and the start that chooses between it and the one in this file.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))] // only a device has a card with a record; the emulator has the self-test
pub mod start;
#[cfg_attr(not(all(feature = "cm5", feature = "p15-write")), allow(dead_code))]
pub mod v4;

const MAGIC: &[u8; 8] = b"HQANCH1\0";
const MAGIC2: &[u8; 8] = b"HQANCH2\0";
const MAGIC3: &[u8; 8] = b"HQANCH3\0";
const HAS_KEY: u64 = 1;
const HAS_OWNER: u64 = 2;

/// What is pinned on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub key: Option<[u8; 32]>,
    pub policy_floor: u64,
    pub seq: u64,
    /// ADR 0058 D3: the owner's enrolled configuration key (None until enrolled).
    pub owner: Option<[u8; 32]>,
    /// Rotation generation of the owner key (1 at enrollment).
    pub owner_gen: u64,
    /// ADR 0059 Phase 0.3: WAN / WIFI generation floors (record v3).
    pub cfg: CfgGens,
}

/// Per-type configuration generations (ADR 0059 Phase 0.3, H1). `cur` = the generation last accepted at boot;
/// `floor` = the lowest one still allowed. Accepting a NEWER generation moves the floor to the previous one, so a
/// one-step rollback (the other A/B half, or the boot baseline it replaced) stays possible while any OLDER signed
/// file replayed from the card is refused. cfgd (Phase 2) replaces this with "commit raises the floor to LKG".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CfgGens {
    pub wan_cur: u64,
    pub wan_floor: u64,
    pub wifi_cur: u64,
    pub wifi_floor: u64,
    /// ADR 0059 step 3: the generation of the last COMMITTED HQCFG1 bundle (cfgd); a new bundle must be above it.
    pub cfg_floor: u64,
}
impl CfgGens {
    pub const ZERO: CfgGens = CfgGens { wan_cur: 0, wan_floor: 0, wifi_cur: 0, wifi_floor: 0, cfg_floor: 0 };
}

/// Factory reset: the WAN / WIFI / bundle generation floors go back to zero — the store copies they protected were
/// just erased, and the unit must come back "as shipped" with its boot-partition baseline (metal batch 60: a kept WAN
/// floor of 14 refused the shipped gen-2 WAN.TXT -> DHCP, no management VLAN). The owner key and the POLICY floor
/// (ADR 0049 D1) stay. Replaying an OLDER card file still needs physical card access (= a reflash anyway).
#[cfg(all(feature = "cm5", feature = "p15-write"))]
pub fn reset_cfg_floors() -> Result<(), &'static str> {
    let Some((mut dev, lo)) = header_dev() else { return Err("no DataVolume") };
    let k = mac_key();
    // a locked device has no floors to give back, and the reset goes on
    let Some(p) = start::read(&dev, lo, k.as_ref()).unwrap_or(None) else { return Ok(()) };
    if p.cfg == CfgGens::ZERO {
        return Ok(());
    }
    if !start::save(&mut dev, lo, k.as_ref(), Anchor { cfg: CfgGens::ZERO, ..p }, false) {
        return Err("anchor write / readback failed");
    }
    unsafe { (CFG, SAVED) = (CfgGens::ZERO, Saved::Yes) };
    Ok(())
}

/// Self-tests only: put the RAM generation state back.
pub fn test_set_cfg(c: CfgGens) {
    unsafe { CFG = c };
}

/// Where the generation floors in force are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saved {
    /// Written and read back, or nothing to write.
    Yes,
    /// This image or this card has no place for them (no DataVolume): they last until the restart.
    NoPlace,
    /// The write failed. The new floors hold until the restart; after it, an older signed file would pass again.
    Failed,
}
static mut SAVED: Saved = Saved::Yes;

/// The state of the last write of the generation floors (`/api/anchor`).
pub fn cfg_saved() -> Saved {
    unsafe { SAVED }
}

/// Take `n` as the generations in force and write them. After a failed write the next call tries again, also when
/// nothing changed.
fn put_cfg(n: CfgGens, save: &mut dyn FnMut(CfgGens) -> Saved) -> Saved {
    if n == cfg_gens() && cfg_saved() != Saved::Failed {
        return cfg_saved();
    }
    unsafe { CFG = n };
    let s = save(n);
    if s == Saved::Failed {
        arch_aarch64::_print(format_args!(" [ANCHOR] the generation floors could NOT be written: they hold until the restart, then an older signed configuration would be accepted again\n"));
    }
    unsafe { SAVED = s };
    s
}

/// The floors into the record at `lo`. No valid record there = failed: a new one would look like a first start.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
fn save_at(dev: &mut dyn BlockDev, lo: u64, k: Option<&[u8; 32]>, n: CfgGens) -> Saved {
    match start::read(dev, lo, k) {
        Ok(Some(p)) if start::save(dev, lo, k, Anchor { cfg: n, ..p }, false) => Saved::Yes,
        _ => Saved::Failed,
    }
}

fn save_cfg(_n: CfgGens) -> Saved {
    #[cfg(all(feature = "cm5", feature = "p15-write"))]
    if let Some((mut dev, lo)) = header_dev() {
        return save_at(&mut dev, lo, mac_key().as_ref(), _n);
    }
    Saved::NoPlace
}

/// cfgd committed a bundle: persist its generation as the bundle floor (never lowers it).
pub fn commit_cfg_floor(g: u64) -> Saved {
    commit_with(g, &mut save_cfg)
}
fn commit_with(g: u64, save: &mut dyn FnMut(CfgGens) -> Saved) -> Saved {
    let n = cfg_gens();
    put_cfg(CfgGens { cfg_floor: n.cfg_floor.max(g), ..n }, save)
}

/// The pure acceptance rule: `Err` = below the floor (a replay); `Ok((cur, floor))` = the new pair.
pub fn accept_gen(cur: u64, floor: u64, g: u64) -> Result<(u64, u64), ()> {
    if g < floor {
        return Err(());
    }
    if cur == 0 {
        return Ok((g, g)); // first accepted generation: nothing older may come back
    }
    if g > cur {
        return Ok((g, floor.max(cur)));
    }
    Ok((g, floor)) // the same generation, or a rollback within the window
}

/// The boot decision (pure — `[P-anchor]` covers every row of the table above).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Nothing pinned yet and the image carries a key: pin it.
    Pin([u8; 32]),
    /// Use the pinned key (the image agrees, or carries none).
    Keep([u8; 32]),
    /// The image carries a DIFFERENT key: keep the pinned one, report the conflict.
    Conflict { pinned: [u8; 32] },
    /// Standalone: no key anywhere.
    Standalone,
    /// The trust record does not decide (`start::locked`): the key of the image, or one that nobody has.
    Locked([u8; 32]),
}

impl Decision {
    pub fn effective(self) -> Option<[u8; 32]> {
        match self {
            Decision::Pin(k) | Decision::Keep(k) | Decision::Locked(k) => Some(k),
            Decision::Conflict { pinned } => Some(pinned),
            Decision::Standalone => None,
        }
    }
}

pub fn decide(pinned: Option<[u8; 32]>, image: Option<[u8; 32]>) -> Decision {
    match (pinned, image) {
        (None, Some(k)) => Decision::Pin(k),
        (None, None) => Decision::Standalone,
        (Some(p), Some(k)) if p != k => Decision::Conflict { pinned: p },
        (Some(p), _) => Decision::Keep(p),
    }
}

#[optimize(size)] fn encode(a: &Anchor) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(MAGIC2);
    s[8..16].copy_from_slice(&a.seq.to_le_bytes());
    let flags = if a.key.is_some() { HAS_KEY } else { 0 } | if a.owner.is_some() { HAS_OWNER } else { 0 };
    s[16..24].copy_from_slice(&flags.to_le_bytes());
    if let Some(k) = a.key {
        s[24..56].copy_from_slice(&k);
    }
    s[56..64].copy_from_slice(&a.policy_floor.to_le_bytes());
    if let Some(k) = a.owner {
        s[64..96].copy_from_slice(&k);
    }
    s[96..104].copy_from_slice(&a.owner_gen.to_le_bytes());
    s[..8].copy_from_slice(MAGIC3);
    s[104..112].copy_from_slice(&a.cfg.wan_cur.to_le_bytes());
    s[112..120].copy_from_slice(&a.cfg.wan_floor.to_le_bytes());
    s[120..128].copy_from_slice(&a.cfg.wifi_cur.to_le_bytes());
    s[128..136].copy_from_slice(&a.cfg.wifi_floor.to_le_bytes());
    s[136..144].copy_from_slice(&a.cfg.cfg_floor.to_le_bytes());
    let h = boot_abi::sha256::digest(&s[..144]);
    s[144..176].copy_from_slice(&h);
    s
}

#[optimize(size)] fn decode(s: &[u8; 512]) -> Option<Anchor> {
    let u = |o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap());
    let v3 = &s[..8] == MAGIC3;
    let v2 = v3 || &s[..8] == MAGIC2;
    let ok = if v3 {
        boot_abi::sha256::digest(&s[..144])[..] == s[144..176]
    } else if v2 {
        boot_abi::sha256::digest(&s[..104])[..] == s[104..136]
    } else {
        &s[..8] == MAGIC && boot_abi::sha256::digest(&s[..64])[..] == s[64..96]
    };
    if !ok {
        return None;
    }
    let key = (u(16) & HAS_KEY != 0).then(|| s[24..56].try_into().unwrap());
    let owner = (v2 && u(16) & HAS_OWNER != 0).then(|| s[64..96].try_into().unwrap());
    let cfg = if v3 { CfgGens { wan_cur: u(104), wan_floor: u(112), wifi_cur: u(120), wifi_floor: u(128), cfg_floor: u(136) } } else { CfgGens::ZERO };
    Some(Anchor { key, policy_floor: u(56), seq: u(8), owner, owner_gen: if v2 { u(96) } else { 0 }, cfg })
}

/// The owner-enrollment proof of possession: the NEW key signs `HQENR1 ‖ key`.
pub fn enroll_msg(k: &[u8; 32]) -> [u8; 38] {
    let mut m = [0u8; 38];
    m[..6].copy_from_slice(b"HQENR1");
    m[6..].copy_from_slice(k);
    m
}
/// The rotation message the CURRENT owner key signs: `HQROT1 ‖ new key ‖ generation`.
pub fn rotate_msg(k: &[u8; 32], gen: u64) -> [u8; 46] {
    let mut m = [0u8; 46];
    m[..6].copy_from_slice(b"HQROT1");
    m[6..38].copy_from_slice(k);
    m[38..].copy_from_slice(&gen.to_le_bytes());
    m
}
fn ed_ok(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    // G46 F1: under a small-order key a fixed signature verifies for any message; such a key signs nothing
    if hal::smallorder::is_small_order(pk) {
        return false;
    }
    match (ed25519_compact::PublicKey::from_slice(pk), ed25519_compact::Signature::from_slice(sig)) {
        (Ok(p), Ok(s)) => p.verify(msg, &s).is_ok(),
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerErr {
    /// Already enrolled: only a rotation signed by the enrolled key replaces it.
    AlreadyEnrolled,
    /// Nothing enrolled yet: rotate has nothing to rotate from.
    NotEnrolled,
    /// The new key's proof of possession does not verify.
    BadProof,
    /// The rotation is not signed by the enrolled owner key.
    BadRotation,
    /// The rotation generation is not above the current one.
    StaleGeneration,
    /// The new key equals the vendor key or the current owner key.
    SameKey,
    /// The new key is a small-order point: anyone can sign for it (G46 review 2026-12-16, F1).
    WeakKey,
}

/// Pure enrollment check (`[P-anchor]`): returns the record to persist.
pub fn check_enroll(cur: Anchor, k: &[u8; 32], proof: &[u8; 64]) -> Result<Anchor, OwnerErr> {
    if cur.owner.is_some() {
        return Err(OwnerErr::AlreadyEnrolled);
    }
    if hal::smallorder::is_small_order(k) {
        return Err(OwnerErr::WeakKey);
    }
    if cur.key == Some(*k) {
        return Err(OwnerErr::SameKey);
    }
    if !ed_ok(k, &enroll_msg(k), proof) {
        return Err(OwnerErr::BadProof);
    }
    Ok(Anchor { owner: Some(*k), owner_gen: 1, ..cur })
}

/// Pure rotation check: signed by the enrolled owner key, generation strictly increasing, and the new key proves
/// possession too.
pub fn check_rotate(cur: Anchor, k: &[u8; 32], gen: u64, sig: &[u8; 64], proof: &[u8; 64]) -> Result<Anchor, OwnerErr> {
    let Some(old) = cur.owner else { return Err(OwnerErr::NotEnrolled) };
    if hal::smallorder::is_small_order(k) {
        return Err(OwnerErr::WeakKey);
    }
    if old == *k || cur.key == Some(*k) {
        return Err(OwnerErr::SameKey);
    }
    if gen <= cur.owner_gen {
        return Err(OwnerErr::StaleGeneration);
    }
    if !ed_ok(&old, &rotate_msg(k, gen), sig) {
        return Err(OwnerErr::BadRotation);
    }
    if !ed_ok(k, &enroll_msg(k), proof) {
        return Err(OwnerErr::BadProof);
    }
    Ok(Anchor { owner: Some(*k), owner_gen: gen, ..cur })
}

/// The newest valid record in the two sectors at `lo` (None = never written / both torn).
pub fn load(d: &dyn BlockDev, lo: u64) -> Option<Anchor> {
    let mut best: Option<Anchor> = None;
    for i in 0..2 {
        let mut s = [0u8; 512];
        if d.read_block(lo + i, &mut s).is_ok() {
            if let Some(a) = decode(&s) {
                if best.is_none_or(|b| a.seq > b.seq) {
                    best = Some(a);
                }
            }
        }
    }
    best
}

/// Write `a` (with seq = previous + 1) into the OLDER of the two sectors, then read it back.
pub fn store(d: &mut dyn BlockDev, lo: u64, prev: Option<Anchor>, mut a: Anchor) -> bool {
    a.seq = prev.map_or(1, |p| p.seq + 1);
    let slot = a.seq % 2;
    let s = encode(&a);
    if d.write_block(lo + slot, &s).is_err() {
        return false;
    }
    let mut r = [0u8; 512];
    d.read_block(lo + slot, &mut r).is_ok() && r == s
}

static mut EFFECTIVE: Option<Option<[u8; 32]>> = None;
static mut FLOOR: u64 = 0;
static mut OWNER: Option<[u8; 32]> = None;
static mut CFG: CfgGens = CfgGens::ZERO;

/// The WAN / WIFI generation state installed at boot (all zero = nothing accepted yet / no DataVolume).
pub fn cfg_gens() -> CfgGens {
    unsafe { CFG }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CfgTy {
    Wan,
    Wifi,
}

/// ADR 0059 Phase 0.3: check a verified WAN / WIFI generation against its floor and, when accepted, persist the
/// new (cur, floor). Err = a replay below the floor (the caller refuses the file). Ok = the file is accepted, and
/// whether its generation is also on the card: the caller goes on in either case (a device whose card refuses a write
/// must keep its network), the failure is on the console and in `/api/anchor`.
pub fn accept_cfg(t: CfgTy, g: u64, from_store: bool) -> Result<Saved, u64> {
    accept_with(t, g, from_store, &mut save_cfg)
}
fn accept_with(t: CfgTy, g: u64, from_store: bool, save: &mut dyn FnMut(CfgGens) -> Saved) -> Result<Saved, u64> {
    let c = cfg_gens();
    let (cur, floor) = match t {
        CfgTy::Wan => (c.wan_cur, c.wan_floor),
        CfgTy::Wifi => (c.wifi_cur, c.wifi_floor),
    };
    // peer review 2026-11-10: the one-step rollback window applies only to the STORE (an owner-authenticated
    // rollback); a file on the card must be at least the generation already in force (a card writer cannot replay
    // even the immediately previous signed file). The stored floor itself is unchanged by this check.
    if !from_store && cur != 0 && g < cur {
        return Err(cur);
    }
    let (ncur, nfloor) = accept_gen(cur, floor, g).map_err(|_| floor)?;
    let mut n = c;
    match t {
        CfgTy::Wan => (n.wan_cur, n.wan_floor) = (ncur, nfloor),
        CfgTy::Wifi => (n.wifi_cur, n.wifi_floor) = (ncur, nfloor),
    }
    Ok(put_cfg(n, save))
}
static mut OWNER_GEN: u64 = 0;

/// The enrolled owner configuration key (ADR 0058 D3) and its rotation generation.
pub fn owner() -> Option<[u8; 32]> {
    unsafe { OWNER }
}
pub fn owner_gen() -> u64 {
    unsafe { OWNER_GEN }
}
pub fn install_owner(k: Option<[u8; 32]>, gen: u64) {
    unsafe {
        OWNER = k;
        OWNER_GEN = gen;
    }
}

/// Install the boot decision: from now on `policysig::key()` returns the effective key.
pub fn install(dec: Decision, floor: u64) {
    unsafe {
        EFFECTIVE = Some(dec.effective());
        FLOOR = floor;
    }
}

/// The effective key once `install` ran (None before — the caller falls back to the compiled key).
pub fn effective() -> Option<Option<[u8; 32]>> {
    unsafe { *core::ptr::addr_of!(EFFECTIVE) }
}

/// The persisted POLICY generation floor (0 before `install`).
pub fn policy_floor() -> u64 {
    unsafe { FLOOR }
}

/// `[P-anchor]`: the decision table, the record round trip, A/B sectors and a torn newest copy.
pub fn selftest() -> bool {
    struct Mem([[u8; 512]; 2]);
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            2
        }
        fn read_block(&self, lba: u64, b: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            *b = *self.0.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, b: &[u8; 512]) -> Result<(), hal::BlockErr> {
            *self.0.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *b;
            Ok(())
        }
    }
    let (k, j) = ([7u8; 32], [9u8; 32]);
    let table = decide(None, Some(k)) == Decision::Pin(k)
        && decide(None, None) == Decision::Standalone
        && decide(Some(k), Some(k)) == Decision::Keep(k)
        && decide(Some(k), Some(j)) == Decision::Conflict { pinned: k }
        && decide(Some(k), Some(j)).effective() == Some(k)
        && decide(Some(k), None) == Decision::Keep(k);
    let mut m = Mem([[0; 512]; 2]);
    let empty = load(&m, 0).is_none();
    let a1 = Anchor { key: Some(k), policy_floor: 3, seq: 0, owner: None, owner_gen: 0, cfg: CfgGens::ZERO };
    let w1 = store(&mut m, 0, None, a1);
    let r1 = load(&m, 0);
    let w2 = store(&mut m, 0, r1, Anchor { key: Some(k), policy_floor: 5, seq: 0, owner: None, owner_gen: 0, cfg: CfgGens::ZERO });
    let r2 = load(&m, 0);
    let round = w1 && w2 && r1.map(|a| (a.key, a.policy_floor, a.seq)) == Some((Some(k), 3, 1))
        && r2.map(|a| (a.policy_floor, a.seq)) == Some((5, 2));
    // a torn newest copy (seq 2 lives in sector 0) falls back to the older record
    m.0[0][30] ^= 1;
    let torn = load(&m, 0).map(|a| a.policy_floor) == Some(3);
    // an HQANCH1 record (before ADR 0058 D3) still decodes, with no owner
    let mut v1 = [0u8; 512];
    v1[..8].copy_from_slice(MAGIC);
    v1[8..16].copy_from_slice(&4u64.to_le_bytes());
    v1[16..24].copy_from_slice(&HAS_KEY.to_le_bytes());
    v1[24..56].copy_from_slice(&k);
    v1[56..64].copy_from_slice(&6u64.to_le_bytes());
    let h = boot_abi::sha256::digest(&v1[..64]);
    v1[64..96].copy_from_slice(&h);
    let compat = decode(&v1) == Some(Anchor { key: Some(k), policy_floor: 6, seq: 4, owner: None, owner_gen: 0, cfg: CfgGens::ZERO });
    // ADR 0058 D3 owner key: enroll needs the new key's proof; one-shot; rotation signed by the enrolled key,
    // generation strictly increasing; the vendor key and the POLICY floor are carried unchanged
    let kp = |b: u8| ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([b; 32]));
    let sign = |p: &ed25519_compact::KeyPair, m: &[u8]| -> [u8; 64] { *p.sk.sign(m, Some(ed25519_compact::Noise::from_slice(&[5u8; 16]).unwrap())) };
    let (o1, o2, x) = (kp(0x51), kp(0x52), kp(0x53));
    let (p1, p2): ([u8; 32], [u8; 32]) = (*o1.pk, *o2.pk);
    let base = Anchor { key: Some(k), policy_floor: 5, seq: 2, owner: None, owner_gen: 0, cfg: CfgGens::ZERO };
    let proof1 = sign(&o1, &enroll_msg(&p1));
    let e = check_enroll(base, &p1, &proof1);
    let enroll = e == Ok(Anchor { owner: Some(p1), owner_gen: 1, ..base })
        && check_enroll(base, &p1, &sign(&x, &enroll_msg(&p1))) == Err(OwnerErr::BadProof)
        && check_enroll(base, &k, &proof1) == Err(OwnerErr::SameKey)
        && e.is_ok_and(|a| check_enroll(a, &p2, &sign(&o2, &enroll_msg(&p2))) == Err(OwnerErr::AlreadyEnrolled));
    let cur = e.unwrap_or(base);
    let proof2 = sign(&o2, &enroll_msg(&p2));
    let rot = check_rotate(cur, &p2, 2, &sign(&o1, &rotate_msg(&p2, 2)), &proof2);
    let rotate = rot == Ok(Anchor { owner: Some(p2), owner_gen: 2, ..cur })
        && check_rotate(cur, &p2, 2, &sign(&x, &rotate_msg(&p2, 2)), &proof2) == Err(OwnerErr::BadRotation)
        && check_rotate(cur, &p2, 1, &sign(&o1, &rotate_msg(&p2, 1)), &proof2) == Err(OwnerErr::StaleGeneration)
        && check_rotate(cur, &p2, 3, &sign(&o1, &rotate_msg(&p2, 2)), &proof2) == Err(OwnerErr::BadRotation)
        && check_rotate(cur, &p2, 2, &sign(&o1, &rotate_msg(&p2, 2)), &proof1) == Err(OwnerErr::BadProof)
        && check_rotate(base, &p2, 2, &sign(&o1, &rotate_msg(&p2, 2)), &proof2) == Err(OwnerErr::NotEnrolled);
    // G46 F1: a small-order key (here y = p - 1, order 2) with the forged signature R = identity, S = 0, which the
    // pinned ed25519-compact accepts for it, is refused at enroll and at rotate
    let mut weak = [0xffu8; 32];
    weak[0] = 0xec;
    weak[31] = 0x7f;
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let weak_refused = check_enroll(base, &weak, &forged) == Err(OwnerErr::WeakKey)
        && check_rotate(cur, &weak, 2, &sign(&o1, &rotate_msg(&weak, 2)), &forged) == Err(OwnerErr::WeakKey)
        && !ed_ok(&weak, b"anything", &forged);
    // the owner fields survive the A/B store and a later floor raise
    let mut m2 = Mem([[0; 512]; 2]);
    let w3 = store(&mut m2, 0, None, cur);
    let r3 = load(&m2, 0);
    let w4 = store(&mut m2, 0, r3, Anchor { policy_floor: 9, ..r3.unwrap_or(cur) });
    let persist = w3 && w4 && load(&m2, 0).is_some_and(|a| a.owner == Some(p1) && a.owner_gen == 1 && a.key == Some(k) && a.policy_floor == 9);
    // which key verifies a configuration file: a store copy only the owner key; the boot-partition baseline also
    // the vendor key once an owner is enrolled (never a lock-out); nothing enrolled = the vendor key as before
    let saved = (owner(), owner_gen());
    install_owner(None, 0);
    let v = crate::policysig::key();
    let before = crate::policysig::config_keys(true) == [v, None] && crate::policysig::config_keys(false) == [v, None];
    install_owner(Some(p1), 1);
    let after = crate::policysig::config_keys(true) == [Some(p1), None] && crate::policysig::config_keys(false) == [Some(p1), v];
    install_owner(saved.0, saved.1);
    let scope = before && after;
    // ADR 0059 Phase 0.3: WAN / WIFI generation floors — the first accepted generation is its own floor; a newer one
    // moves the floor to the previous (one-step rollback stays possible); anything older is a replay; v3 record round
    // trip, and a v2 record decodes with no floors
    let rule = accept_gen(0, 0, 5) == Ok((5, 5)) && accept_gen(5, 5, 6) == Ok((6, 5)) && accept_gen(6, 5, 5) == Ok((5, 5))
        && accept_gen(6, 5, 4) == Err(()) && accept_gen(6, 5, 9) == Ok((9, 6)) && accept_gen(9, 6, 9) == Ok((9, 6));
    let g3 = CfgGens { wan_cur: 9, wan_floor: 6, wifi_cur: 3, wifi_floor: 3, cfg_floor: 4 };
    let mut m3 = Mem([[0; 512]; 2]);
    let w5 = store(&mut m3, 0, None, Anchor { cfg: g3, ..cur });
    let v3 = w5 && load(&m3, 0).is_some_and(|a| a.cfg == g3 && a.owner == Some(p1) && a.policy_floor == cur.policy_floor);
    let mut v2r = [0u8; 512];
    v2r[..8].copy_from_slice(MAGIC2);
    v2r[16..24].copy_from_slice(&HAS_KEY.to_le_bytes());
    v2r[24..56].copy_from_slice(&k);
    let h2 = boot_abi::sha256::digest(&v2r[..104]);
    v2r[104..136].copy_from_slice(&h2);
    let v2compat = decode(&v2r).is_some_and(|a| a.key == Some(k) && a.cfg == CfgGens::ZERO);
    // the store path keeps the one-step rollback window; a file on the card must be >= the generation in force
    let saved = cfg_gens();
    unsafe { CFG = CfgGens { wan_cur: 6, wan_floor: 5, ..CfgGens::ZERO } };
    let card = accept_cfg(CfgTy::Wan, 5, false) == Err(6);
    let store_rb = accept_cfg(CfgTy::Wan, 5, true).is_ok() && cfg_gens().wan_floor == 5;
    // a refused write: the generation is accepted and in force, "failed" is reported, the next acceptance writes it even
    // though nothing changed; a card without a valid record stays "failed" and gets no new one
    let saved_state = cfg_saved();
    unsafe { (CFG, SAVED) = (g3, Saved::Yes) };
    let mut m4 = Mem([[0; 512]; 2]);
    let none = save_at(&mut m4, 0, None, g3) == Saved::Failed && m4.0 == [[0; 512]; 2];
    let w6 = store(&mut m4, 0, None, Anchor { cfg: g3, ..cur });
    let mut tries = 0;
    let mut broken = |_: CfgGens| {
        tries += 1;
        Saved::Failed
    };
    let fail = accept_with(CfgTy::Wan, 11, false, &mut broken) == Ok(Saved::Failed) && cfg_gens().wan_cur == 11 && cfg_saved() == Saved::Failed
        && commit_with(3, &mut broken) == Saved::Failed && accept_with(CfgTy::Wan, 10, false, &mut broken) == Err(11) && tries == 2;
    let again = accept_with(CfgTy::Wan, 11, false, &mut |n| save_at(&mut m4, 0, None, n)) == Ok(Saved::Yes) && cfg_saved() == Saved::Yes
        && load(&m4, 0).is_some_and(|a| (a.cfg.wan_cur, a.cfg.wan_floor, a.cfg.cfg_floor, a.owner) == (11, 9, 4, Some(p1)));
    let quiet = accept_with(CfgTy::Wan, 11, false, &mut |_| Saved::Failed) == Ok(Saved::Yes); // nothing to write
    let lost = none && w6 && fail && again && quiet;
    unsafe { (CFG, SAVED) = (saved, saved_state) };
    let floors = rule && v3 && v2compat && card && store_rb && lost;
    let owner_ok = compat && enroll && rotate && weak_refused && persist && scope && floors;
    let pass = table && empty && round && torn && owner_ok;
    arch_aarch64::_print(format_args!(
        " [P-anchor] {} — device-pinned policy trust anchor (ADR 0049 D1 TOFU): first key pinned, same key kept, a DIFFERENT image key ignored in favour of the pin, no key in the image never downgrades to unsigned={} ; sealed A/B record round trip (key + persisted POLICY floor)={} ; torn newest copy falls back to the older={} ; ADR 0058 D3 owner key: HQANCH1 compat={} enroll (proof of possession, one-shot, not the vendor key)={} rotate (signed by the enrolled key, generation up, new key proves possession)={} persisted with the vendor key + floor={} key scope (store copy = owner key only, boot-partition baseline also vendor)={} ; ADR 0059 0.3 WAN/WIFI floors: rule (first=floor, newer moves floor to previous, older refused)={} v3 record={} v2 decodes with no floors={}\n",
        if pass { "PASS" } else { "FAIL" }, table, empty && round, torn, compat, enroll, rotate, persist, scope, rule, v3, v2compat));
    arch_aarch64::_print(format_args!(
        " [P-anchor] G46 F1: a small-order owner key (forged R = identity, S = 0) refused at enroll and rotate, and it verifies nothing={}\n",
        weak_refused));
    arch_aarch64::_print(format_args!(
        " [P-anchor] a failed write of the generation floors is reported, not lost: the file is accepted, the floor holds and the next acceptance writes it={} | no valid record on the card: failed, and no new record={}\n",
        fail && again && quiet, none));
    pass
}

/// The MAC key of the trust record (None = no device secret).
#[cfg(all(feature = "cm5", feature = "p15-write"))]
fn mac_key() -> Option<[u8; 32]> {
    #[cfg(feature = "hboot")]
    return v4::key(crate::seal_srk().as_ref().map(|s| &s[..]));
    #[cfg(not(feature = "hboot"))]
    None
}

/// What [`boot`] found, for the console.
pub struct Booted {
    pub dec: Decision,
    pub floor: u64,
    pub wrote: bool,
    pub odd: bool,
}

/// CM5 boot: which trust record decides (`start`), against the image's compiled key; pin on first use, install the result.
/// Without a DataVolume (no persistence in this image or card) nothing can be pinned and the image key is used as before.
/// `settled` = this image is committed, `other_keeps` = the image in the other slot keeps journal records it does not know.
#[cfg(all(feature = "cm5", feature = "p15-write"))]
#[optimize(size)] pub fn boot(image: Option<[u8; 32]>, settled: bool, other_keeps: bool) -> Booted {
    let until = crate::superv::now_ms() + READ_MS;
    let Some((dev, lo)) = (0..3).find_map(|i| {
        arch_aarch64::emmc::wait_ms(i * AGAIN_MS);
        if i == 0 || crate::superv::now_ms() < until { header_dev() } else { None }
    }) else {
        let dec = start::no_card(image);
        install(dec, 0);
        return Booted { dec, floor: 0, wrote: false, odd: false };
    };
    #[cfg(feature = "hboot")]
    let srk = crate::seal_srk();
    #[cfg(not(feature = "hboot"))]
    let srk: Option<[u8; 32]> = None;
    let mut dev = Again(dev, until);
    let says = journal_region(&dev).map_or(v4::Journal::Damaged, |(a, b)| crate::ownerjournal::Journal::look(&dev, a, b, srk.as_ref()));
    let s = start::start(&mut dev, lo, mac_key().as_ref(), image, says, settled, other_keeps);
    let r = s.rec;
    let floor = r.map_or(0, |a| a.policy_floor);
    install(s.dec, floor);
    install_owner(r.and_then(|a| a.owner), r.map_or(0, |a| a.owner_gen));
    unsafe { CFG = r.map_or(CfgGens::ZERO, |a| a.cfg) };
    Booted { dec: s.dec, floor, wrote: s.wrote, odd: s.odd }
}
#[cfg(all(feature = "cm5", feature = "p15-write"))]
const AGAIN_MS: u64 = 20;
/// All reads of the start together. A card that answers needs a few ms; one that is silent takes seconds for each read, and this
/// is far below the limit of the start watchdog for this stage (110 s). Whatever was not read by then counts as unreadable.
#[cfg(all(feature = "cm5", feature = "p15-write"))]
const READ_MS: u64 = 10_000;
/// The card for the start: one failed read would lock the device for this start, or take back a good update. Three tries.
#[cfg(all(feature = "cm5", feature = "p15-write"))]
struct Again(arch_aarch64::emmc::Emmc, u64);
#[cfg(all(feature = "cm5", feature = "p15-write"))]
impl BlockDev for Again {
    fn block_count(&self) -> u64 {
        self.0.block_count()
    }
    fn read_block(&self, lba: u64, b: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
        let mut r = Err(hal::BlockErr::Io);
        for i in 0..3 {
            arch_aarch64::emmc::wait_ms(if i == 0 { 0 } else { AGAIN_MS });
            if r.is_ok() || crate::superv::now_ms() >= self.1 {
                break;
            }
            r = self.0.read_block(lba, b);
        }
        r
    }
    fn write_block(&mut self, lba: u64, b: &[u8; 512]) -> Result<(), hal::BlockErr> {
        self.0.write_block(lba, b)
    }
    fn flush(&mut self) -> Result<(), hal::BlockErr> {
        self.0.flush()
    }
}
#[cfg(all(feature = "cm5", feature = "p15-write"))]
fn journal_region(dev: &dyn BlockDev) -> Option<(u64, u64)> {
    let mut mbr = [0u8; 512];
    dev.read_block(0, &mut mbr).ok()?;
    Some(crate::datavol::DataVol::from_mbr(&mbr)?.region(crate::datavol::Region::Journal))
}

/// A newer signed POLICY generation was accepted: it is the floor from now on (never lowers it). False = not written,
/// so it holds until the restart only.
#[cfg(all(feature = "cm5", feature = "p15-write"))]
pub fn raise_policy_floor(gen: u64) -> bool {
    unsafe { FLOOR = FLOOR.max(gen) };
    let Some((mut dev, lo)) = header_dev() else { return false };
    let k = mac_key();
    let Ok(prev) = start::read(&dev, lo, k.as_ref()) else { return false };
    if gen <= prev.map_or(0, |a| a.policy_floor) {
        return true;
    }
    let key = prev.and_then(|a| a.key); // (the key of an image on trial is in force, and is not kept)
    start::save(&mut dev, lo, k.as_ref(), Anchor { key, policy_floor: gen, seq: 0, owner: prev.and_then(|a| a.owner), owner_gen: prev.map_or(0, |a| a.owner_gen), cfg: prev.map_or(CfgGens::ZERO, |a| a.cfg) }, false)
}

/// ADR 0058 D3: enroll (rotate = None) or rotate (Some((gen, sig))) the owner key and persist it. The vendor key
/// and the POLICY floor are carried unchanged. A rotation is signed over `HQROT1`, or over `HQROT2` and this device's number
/// once the record with the MAC is in force.
#[cfg(all(feature = "cm5", feature = "p15-write"))]
pub fn set_owner(k: &[u8; 32], proof: &[u8; 64], rotate: Option<(u64, [u8; 64])>) -> Result<u64, &'static str> {
    let Some((mut dev, lo)) = header_dev() else { return Err("no DataVolume: nothing can be pinned on this card") };
    let fresh = Anchor { key: effective().flatten(), policy_floor: policy_floor(), seq: 0, owner: None, owner_gen: 0, cfg: cfg_gens() };
    let next = start::set_owner(&mut dev, lo, mac_key().as_ref(), &crate::config_device_id(), fresh, (k, proof), rotate)?;
    install_owner(next.owner, next.owner_gen);
    crate::ownerapi::write_anchor_note();
    Ok(next.owner_gen)
}

pub fn owner_err(e: OwnerErr) -> &'static str {
    match e {
        OwnerErr::AlreadyEnrolled => "an owner key is already enrolled (rotate it with a signature by that key)",
        OwnerErr::NotEnrolled => "no owner key enrolled yet (enroll first)",
        OwnerErr::BadProof => "the new key's proof of possession does not verify",
        OwnerErr::BadRotation => "the rotation is not signed by the enrolled owner key",
        OwnerErr::StaleGeneration => "the rotation generation must be above the current one",
        OwnerErr::SameKey => "the new key must differ from the vendor key and the current owner key",
        OwnerErr::WeakKey => "the new key is a small-order point (anyone could sign for it): use a real Ed25519 key",
    }
}

/// An eMMC handle whose only writable sectors are those of the `Header` region: the trust records (its own Gate-2 window).
#[cfg(all(feature = "cm5", feature = "p15-write"))]
fn header_dev() -> Option<(arch_aarch64::emmc::Emmc, u64)> {
    let mut dev = arch_aarch64::emmc::Emmc::probe().ok()?;
    let mut mbr = [0u8; 512];
    dev.read_block(0, &mut mbr).ok()?;
    let dv = crate::datavol::DataVol::from_mbr(&mbr)?;
    let (lo, hi) = dv.region(crate::datavol::Region::Header);
    let (blo, bhi) = dv.bounds();
    dev.set_data_volume(blo, bhi);
    if dev.arm_write_window(lo, hi) != (lo, hi) {
        return None;
    }
    Some((dev, lo))
}
