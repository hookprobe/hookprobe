// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The trust anchor record with a MAC of this device (`HQANCH4`), the rules for moving to it, and the signed orders that
//! change it. Pure: nothing here touches the card by itself. `start` calls it.
//!
//! The records before it are `HQANCH1`..`3` (`anchor.rs`). This one carries a MAC; its key comes from the device secret.
//!
//! Sectors of the DataVolume `Header` region (`lo`): `lo`, `lo+1` the old records; `lo+2`, `lo+3` this one, in turns.
//! This one is NEVER written to the first two: an image that knows only the old ones would find nothing there and take
//! the device for a new one.
//!
//! The MAC says which device wrote a record. Which record is the newest one is said by its number and by the note in the
//! owner journal; the two are read together at a start ([`plan`]).
//!
//! Of two halves the newer one counts. When only the older one is left, the start goes on with it and reports it.
//!
//! A record without any key says only that the device was in use.
//! The change to the FIRST vendor key has no rule here ([`change_vendor`] needs one).
//!
//! The orders are signed with Ed25519 alone, on purpose: the owner's key is of that kind, and an order has to fit into a form.

use super::{ed_ok, Anchor, CfgGens};
use hal::BlockDev;

const MAGIC: &[u8; 8] = b"HQANCH4\0";
const TAG: &[u8; 14] = b"HQANCH4-MAC-v1";
const MAC_AT: usize = 480;
const HAS_VENDOR: u64 = 1;
const HAS_OWNER: u64 = 2;
const MIGRATED: u64 = 4;
/// The first of its two sectors, counted from the start of the region.
const FIRST: u64 = 2;
/// Every signed order of a vendor names the product it is for.
pub const PRODUCT: &[u8; 16] = b"hookprobe-os-001";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor4 {
    pub a: Anchor,
    /// Generation of the vendor key (0 = the one of the first start).
    pub vendor_gen: u64,
    /// The oldest image version this device has agreed to (software floor).
    pub svn_floor: u64,
    /// SHA-256 of the last signed order that changed a key (zero = none).
    pub order: [u8; 32],
    /// Taken over from an old record.
    pub migrated: bool,
}

/// The MAC key. `None` = no device secret: such a unit keeps the old record and says that it is not protected.
pub fn key(srk: Option<&[u8]>) -> Option<[u8; 32]> {
    srk.map(|s| boot_abi::kdf::hkdf_expand32(&boot_abi::kdf::hkdf_extract(b"HQ-anchor-mac", s), b"HQ-anchor-mac-v1"))
}

/// The place is in the MAC: a copy in the other sector does not count as the newer or the older half.
fn mac(k: &[u8; 32], place: u8, s: &[u8; 512]) -> [u8; 32] {
    let mut t = [0u8; 15];
    t[..14].copy_from_slice(TAG);
    t[14] = place;
    boot_abi::kdf::hmac_sha256_2(k, &t, &s[..MAC_AT])
}

pub fn encode(k: &[u8; 32], r: &Anchor4) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(MAGIC);
    let flags = if r.a.key.is_some() { HAS_VENDOR } else { 0 } | if r.a.owner.is_some() { HAS_OWNER } else { 0 } | if r.migrated { MIGRATED } else { 0 };
    let c = &r.a.cfg;
    let n = |s: &mut [u8; 512], at: usize, v: u64| s[at..at + 8].copy_from_slice(&v.to_le_bytes());
    for (at, v) in [(8, r.a.seq), (16, flags), (56, r.vendor_gen), (96, r.a.owner_gen), (104, r.a.policy_floor), (112, c.wan_cur), (120, c.wan_floor), (128, c.wifi_cur), (136, c.wifi_floor), (144, c.cfg_floor), (152, r.svn_floor)] {
        n(&mut s, at, v);
    }
    s[24..56].copy_from_slice(&r.a.key.unwrap_or([0; 32]));
    s[64..96].copy_from_slice(&r.a.owner.unwrap_or([0; 32]));
    s[160..192].copy_from_slice(&r.order);
    let m = mac(k, (r.a.seq & 1) as u8, &s);
    s[MAC_AT..].copy_from_slice(&m);
    s
}

/// `None` = not a record of this device for this place, or bytes that this version does not know.
#[optimize(size)] pub fn decode(k: &[u8; 32], place: u8, s: &[u8; 512]) -> Option<Anchor4> {
    if &s[..8] != MAGIC || !boot_abi::kdf::ct_eq(&mac(k, place, s), &s[MAC_AT..]) {
        return None;
    }
    let u = |o: usize| u64::from_le_bytes(s[o..o + 8].try_into().unwrap());
    let f = u(16);
    if f & !(HAS_VENDOR | HAS_OWNER | MIGRATED) != 0 || s[192..MAC_AT].iter().any(|&b| b != 0) || (u(8) & 1) as u8 != place {
        return None;
    }
    Some(Anchor4 {
        a: Anchor {
            key: (f & HAS_VENDOR != 0).then(|| s[24..56].try_into().unwrap()),
            policy_floor: u(104),
            seq: u(8),
            owner: (f & HAS_OWNER != 0).then(|| s[64..96].try_into().unwrap()),
            owner_gen: u(96),
            cfg: CfgGens { wan_cur: u(112), wan_floor: u(120), wifi_cur: u(128), wifi_floor: u(136), cfg_floor: u(144) },
        },
        vendor_gen: u(56),
        svn_floor: u(152),
        order: s[160..192].try_into().unwrap(),
        migrated: f & MIGRATED != 0,
    })
}

/// What two sectors hold. Damaged, foreign and unreadable are never "new".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load<T> {
    /// No record was ever written here.
    Fresh,
    /// The newest valid one. `true`: the other half is damaged or erased, cannot be read or names other keys. To be reported, and
    /// this one written into both.
    Found(T, bool),
    /// One half is not valid and the other was never written: what a cut in the very first write leaves.
    Torn,
    /// Something is there and nothing of it is valid.
    Invalid,
    Unreadable,
}

fn load_pair<T: Copy>(d: &dyn BlockDev, at: u64, always_two: bool, blank: impl Fn(&[u8; 512]) -> bool, dec: impl Fn(u8, &[u8; 512]) -> Option<T>, of: impl Fn(&T) -> Anchor) -> Load<T> {
    let (mut best, mut blanks, mut dead, mut odd) = (None::<T>, 0, false, false);
    for i in 0..2u8 {
        let mut s = [0u8; 512];
        if d.read_block(at + i as u64, &mut s).is_err() {
            dead = true;
        } else if let Some(r) = dec(i, &s) {
            let (a, b) = (of(&r), best.as_ref().map(&of));
            odd |= b.is_some_and(|b| (a.key, a.owner) != (b.key, b.owner));
            if b.is_none_or(|b| a.seq > b.seq) {
                best = Some(r);
            }
        } else if blank(&s) {
            blanks += 1;
        } else {
            odd = true;
        }
    }
    match best {
        // the half that is lost could be the newer one, but this one is ours and better than none
        Some(r) => Load::Found(r, odd || dead || always_two && blanks > 0),
        None if dead => Load::Unreadable,
        None => [Load::Invalid, Load::Torn, Load::Fresh][blanks],
    }
}
/// This record. Without a key none opens: then only whether there is one (`Invalid`) counts. Bytes of another kind are as
/// good as none.
#[optimize(size)] pub fn load(d: &dyn BlockDev, lo: u64, k: Option<&[u8; 32]>) -> Load<Anchor4> {
    load_pair(d, lo + FIRST, true, |s| &s[..8] != MAGIC, |p, s| decode(k?, p, s), |r| r.a)
}
/// The old record, with the reason when there is none (`anchor::load` cannot tell).
pub fn load_old(d: &dyn BlockDev, lo: u64) -> Load<Anchor> {
    load_pair(d, lo, false, |s| s.iter().all(|&b| b == 0), |_, s| super::decode(s), |r| *r)
}

/// Write one sector and read it back.
fn put(d: &mut dyn BlockDev, at: u64, s: &[u8; 512]) -> bool {
    let mut r = [0u8; 512];
    d.write_block(at, s).is_ok() && d.read_block(at, &mut r).is_ok() && r == *s
}
/// What [`store`] left on the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub r: Anchor4,
    /// The number for the note in the journal: every record with this content has it or a higher one, in whichever half.
    pub note: u64,
    /// The old form was written too. If not, `compare` says so at the next start.
    pub old_too: bool,
}
/// The next record after `prev_seq`. First this one, then the same content in the old form (`mirror_old`): an older image
/// in the other slot then still finds the right owner. Both carry the same number, so a cut between the two shows.
/// `both` = into both halves: the first record of all, a change of a key and a repair. One damaged half then does not bring
/// back what was before.
#[optimize(size)] pub fn store(d: &mut dyn BlockDev, lo: u64, k: &[u8; 32], prev_seq: u64, mut r: Anchor4, both: bool) -> Option<Stored> {
    let note = prev_seq.checked_add(1)?;
    let mut stored = None;
    for n in 0..=both as u64 {
        r.a.seq = note.checked_add(n)?;
        if !put(d, lo + FIRST + (r.a.seq & 1), &encode(k, &r)) {
            break;
        }
        stored = Some(r);
    }
    // a write that did not read back can still be on the card: what counts is what the next start will find
    if stored.is_none_or(|s| s.a.seq != r.a.seq) {
        let Load::Found(f, _) = load(d, lo, Some(k)) else { return None };
        stored = Some(f).filter(|f| *f == Anchor4 { a: Anchor { seq: f.a.seq, ..r.a }, ..r });
    }
    stored.map(|r| Stored { r, note, old_too: mirror_old(d, lo, &r.a) })
}
/// Write the old form. Its other half gets the same content with the number before it, unless an earlier record with the same
/// keys stands there: the older image uses the highest number, and after a step back to it that is its own, because it counts
/// on by itself. Floors are not taken over from it.
///
/// At every moment one half is valid: the half that has nothing valid is written first.
#[optimize(size)] pub fn mirror_old(d: &mut dyn BlockDev, lo: u64, a: &Anchor) -> bool {
    let (own, other) = (lo + (a.seq & 1), lo + (a.seq & 1 ^ 1));
    let low = super::encode(&Anchor { seq: a.seq.saturating_sub(1), ..*a });
    let mut s = [0u8; 512];
    if d.read_block(other, &mut s).is_err() {
        // better ours alone than the one before it for good
        put(d, own, &super::encode(a));
        return false;
    }
    match super::decode(&s) {
        None => put(d, other, &low) && put(d, own, &super::encode(a)),
        Some(o) => put(d, own, &super::encode(a)) && (o.seq < a.seq && (o.key, o.owner) == (a.key, a.owner) || put(d, other, &low)),
    }
}

/// What the start does with the two records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    /// No device secret: as before, and say so.
    Unprotected,
    /// This record decides. Without a note in the journal the note is written at once.
    Use(Anchor4),
    /// Use the old record, do not write this one yet (on trial, or the other slot would lose the note in the journal).
    UseOld(Anchor),
    /// Write this one from the old record and the note, then use it. This happens
    /// once in the life of a device and not again: that is what the note is for.
    Migrate(Anchor),
    /// A device that never had an owner or a key. It gets a record and the note at once, also without any key in it: otherwise
    /// a device in use could later not be told from a new one.
    New,
    /// Forwarding and the built-in protection go on; no enrolment, no new configuration, pack or image.
    Locked(&'static str),
}
/// What the owner journal says. It gets a note with the number of this record after the move to it and after every change of
/// a key, always AFTER the record: a note without the record then never comes from a cut. Its number is [`Stored::note`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journal {
    /// Never written. Without a secret the journal cannot be opened, but its marks show that there is one (`NoNote`).
    Empty,
    /// Intact, without a note. A last record that is cut off in the middle counts as intact (`Replay::damaged` is set for
    /// that too: whoever calls this has to tell the two apart).
    NoNote,
    Noted(u64),
    /// Its head or a record before the last is damaged, or an older copy was put back.
    Damaged,
}
/// `settled` = this image is committed. `other_keeps` = the image in the other slot keeps journal records it does not know.
/// `vendor` = this image brings a vendor key: it is written down at the very first start, so a device with a history has it.
/// Without a vendor key a device with no old record is a new one.
/// One whose earlier images had no vendor key and did not know this record is locked, if an image with a vendor key comes
/// first.
pub fn plan(k: Option<&[u8; 32]>, new: Load<Anchor4>, old: Load<Anchor>, journal: Journal, settled: bool, other_keeps: bool, vendor: bool) -> Plan {
    if k.is_none() {
        // no secret can also mean that it could not be read in this start. A journal exists only where there was a secret
        return if new == Load::Fresh && journal == Journal::Empty { Plan::Unprotected } else { Plan::Locked("this device has no secret in this start, but it had one before") };
    }
    match (new, old, journal) {
        (Load::Found(r, _), _, Journal::Noted(n)) if r.a.seq < n => Plan::Locked("the trust record is older than the journal says"),
        (Load::Found(r, _), _, _) => Plan::Use(r),
        (Load::Invalid, _, _) => Plan::Locked("the trust record is damaged or was not written by this device"),
        (Load::Unreadable, _, _) => Plan::Locked("the trust record cannot be read"),
        (_, _, Journal::Noted(_)) => Plan::Locked("the trust record is gone, and the journal says that there was one"),
        (_, _, Journal::Damaged) => Plan::Locked("there is no trust record, and the journal that could say why is damaged"),
        (_, Load::Found(a, _), _) if settled && other_keeps => Plan::Migrate(a),
        (_, Load::Found(a, _), _) => Plan::UseOld(a),
        (Load::Fresh, Load::Fresh, Journal::NoNote) if vendor => Plan::Locked("both trust records are gone from a device that was in use"),
        (Load::Fresh, Load::Fresh, _) => Plan::New,
        // the very first write of a new device was cut
        (Load::Torn, Load::Fresh, Journal::Empty) => Plan::New,
        (Load::Fresh, Load::Torn, Journal::Empty) => Plan::New,
        (Load::Torn, Load::Fresh, _) => Plan::Locked("the trust record is damaged and there is no old one"),
        (_, Load::Torn | Load::Invalid, _) => Plan::Locked("the old trust record is damaged"),
        (_, Load::Unreadable, _) => Plan::Locked("the old trust record cannot be read"),
    }
}
#[optimize(size)] pub fn migrate(d: &mut dyn BlockDev, lo: u64, k: &[u8; 32], old: Anchor) -> Option<Stored> {
    // a number that no device reaches is not taken over: it would leave no room to count on
    let from = if old.seq < 1 << 40 { old.seq } else { 0 };
    store(d, lo, k, from, Anchor4 { a: old, vendor_gen: 0, svn_floor: 0, order: [0; 32], migrated: true }, true)
}

/// The old copy beside the record in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Copy2 {
    Same,
    /// Missing, or what a cut between the two leaves. Written again.
    Behind,
    /// Something else wrote it, or the power went while a key was changed: other keys
    /// in one half, a damaged half, or a number that is too high. Reported, never taken over, written again.
    Foreign,
}
pub fn compare(new: &Anchor4, old: &Load<Anchor>) -> Copy2 {
    match old {
        Load::Found(o, false) if *o == new.a => Copy2::Same,
        Load::Found(o, true) if *o == new.a => Copy2::Foreign,
        Load::Found(o, _) if o.seq < new.a.seq && (o.key, o.owner) == (new.a.key, new.a.owner) => Copy2::Behind,
        Load::Found(..) | Load::Invalid => Copy2::Foreign,
        _ => Copy2::Behind,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderErr {
    /// There is no key that could give the order.
    NoKey,
    /// This device does not know its own number.
    NoDevice,
    /// It replaces a key that is not the one in force.
    OtherKey,
    SameKey,
    WeakKey,
    StaleGeneration,
    /// Not signed by the key in force.
    BadOrder,
    /// The new key did not sign it too.
    BadProof,
}
/// For the owner who sent the order.
pub fn order_err(e: OrderErr) -> &'static str {
    match e {
        OrderErr::NoKey => "no key enrolled yet that could sign this (enroll first)",
        OrderErr::NoDevice => "this device does not know its own number, so no order can name it",
        OrderErr::OtherKey => "the order replaces a key that is not the one in force",
        OrderErr::SameKey => "the new key must differ from the vendor key and the current owner key",
        OrderErr::WeakKey => "the new key is a small-order point (anyone could sign for it): use a real Ed25519 key",
        OrderErr::StaleGeneration => "the rotation generation must be above the current one",
        OrderErr::BadOrder => "not signed by the key in force over HQROT2, this device, the old key, the new key and the generation (or over HQROT1, the new key and the generation)",
        OrderErr::BadProof => "the new key did not sign the same order",
    }
}
/// `HQVND1 | product | old key | new key | generation`: the vendor key in force hands over to the next one.
pub fn vendor_msg(old: &[u8; 32], new: &[u8; 32], gen: u64) -> [u8; 94] {
    let mut m = [0u8; 94];
    m[..6].copy_from_slice(b"HQVND1");
    m[6..22].copy_from_slice(PRODUCT);
    m[22..54].copy_from_slice(old);
    m[54..86].copy_from_slice(new);
    m[86..].copy_from_slice(&gen.to_le_bytes());
    m
}
/// `HQROT2 | device | old key | new key | generation`: as `HQROT1`, but for one device only (`config_device_id`).
pub fn owner_msg(device: &[u8; 16], old: &[u8; 32], new: &[u8; 32], gen: u64) -> [u8; 94] {
    let mut m = [0u8; 94];
    m[..6].copy_from_slice(b"HQROT2");
    m[6..22].copy_from_slice(device);
    m[22..54].copy_from_slice(old);
    m[54..86].copy_from_slice(new);
    m[86..].copy_from_slice(&gen.to_le_bytes());
    m
}
/// The order, signed by the key in force and by the new one over the same bytes. Returns its hash for the record.
fn order(old: &[u8; 32], new: &[u8; 32], msg: &[u8], sig: &[u8; 64], proof: &[u8; 64]) -> Result<[u8; 32], OrderErr> {
    if hal::smallorder::is_small_order(new) {
        return Err(OrderErr::WeakKey);
    }
    if !ed_ok(old, msg, sig) {
        return Err(OrderErr::BadOrder);
    }
    if !ed_ok(new, msg, proof) {
        return Err(OrderErr::BadProof);
    }
    let mut b = [0u8; 158];
    b[..msg.len()].copy_from_slice(msg);
    b[msg.len()..msg.len() + 64].copy_from_slice(sig);
    Ok(boot_abi::sha256::digest(&b[..msg.len() + 64]))
}
/// `old` is the key the order names: an order for another key says so, and is not just "badly signed".
pub fn change_vendor(cur: &Anchor4, old: &[u8; 32], new: &[u8; 32], gen: u64, sig: &[u8; 64], proof: &[u8; 64]) -> Result<Anchor4, OrderErr> {
    let Some(k) = cur.a.key else { return Err(OrderErr::NoKey) };
    if k != *old {
        return Err(OrderErr::OtherKey);
    }
    if k == *new || cur.a.owner == Some(*new) {
        return Err(OrderErr::SameKey);
    }
    if gen <= cur.vendor_gen {
        return Err(OrderErr::StaleGeneration);
    }
    let h = order(&k, new, &vendor_msg(&k, new, gen), sig, proof)?;
    Ok(Anchor4 { a: Anchor { key: Some(*new), ..cur.a }, vendor_gen: gen, order: h, ..*cur })
}
pub fn change_owner(cur: &Anchor4, device: &[u8; 16], new: &[u8; 32], gen: u64, sig: &[u8; 64], proof: &[u8; 64]) -> Result<Anchor4, OrderErr> {
    let Some(k) = cur.a.owner else { return Err(OrderErr::NoKey) };
    if *device == [0; 16] {
        return Err(OrderErr::NoDevice);
    }
    if k == *new || cur.a.key == Some(*new) {
        return Err(OrderErr::SameKey);
    }
    if gen <= cur.a.owner_gen {
        return Err(OrderErr::StaleGeneration);
    }
    let h = match order(&k, new, &owner_msg(device, &k, new, gen), sig, proof) {
        // What Mission Control signs today: `HQROT1`, and the new key's `HQENR1`. It names no device. The envelope that the
        // route asks for first does: this device, this start, the key in force, the new key and the generation.
        Err(OrderErr::BadOrder) => {
            let m = super::rotate_msg(new, gen);
            if !ed_ok(&k, &m, sig) {
                return Err(OrderErr::BadOrder);
            }
            if !ed_ok(new, &super::enroll_msg(new), proof) {
                return Err(OrderErr::BadProof);
            }
            let mut b = [0u8; 110];
            b[..46].copy_from_slice(&m);
            b[46..].copy_from_slice(sig);
            boot_abi::sha256::digest(&b)
        }
        r => r?,
    };
    Ok(Anchor4 { a: Anchor { owner: Some(*new), owner_gen: gen, ..cur.a }, order: h, ..*cur })
}

/// `[P-anchor4]`.
pub fn selftest() -> bool {
    /// Eight sectors; `dead` = one that gives a read error; `left` = writes until the power goes; `torn` = the first write
    /// that fails then leaves its first half behind.
    struct Mem {
        s: [[u8; 512]; 8],
        dead: Option<u64>,
        left: u32,
        torn: bool,
    }
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            8
        }
        fn read_block(&self, lba: u64, b: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            if self.dead == Some(lba) {
                return Err(hal::BlockErr::OutOfRange);
            }
            *b = *self.s.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, b: &[u8; 512]) -> Result<(), hal::BlockErr> {
            if self.left == 0 {
                if core::mem::take(&mut self.torn) {
                    self.s[lba as usize][..256].copy_from_slice(&b[..256]);
                }
                return Err(hal::BlockErr::OutOfRange);
            }
            self.left -= 1;
            *self.s.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *b;
            Ok(())
        }
    }
    let mem = || Mem { s: [[0; 512]; 8], dead: None, left: u32::MAX, torn: false };
    let kp = |b: u8| ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([b; 32]));
    let sign = |p: &ed25519_compact::KeyPair, m: &[u8]| -> [u8; 64] { *p.sk.sign(m, Some(ed25519_compact::Noise::from_slice(&[5u8; 16]).unwrap())) };
    let (v1, v2, o1, o2, thief) = (kp(0x61), kp(0x62), kp(0x63), kp(0x64), kp(0x65));
    let (k, other) = (key(Some(&[3; 32])).unwrap_or([0; 32]), key(Some(&[4; 32])).unwrap_or([0; 32]));
    let cfg = CfgGens { wan_cur: 11, wan_floor: 10, wifi_cur: 21, wifi_floor: 20, cfg_floor: 30 };
    let old = Anchor { key: Some(*v1.pk), policy_floor: 5, seq: 7, owner: Some(*o1.pk), owner_gen: 2, cfg };
    let full = Anchor4 { a: old, vendor_gen: 3, svn_floor: 2, order: [0xa5; 32], migrated: true };

    // the record: every field comes back, a flipped bit in any byte is refused, another device and the other place are refused
    let s = encode(&k, &full);
    let mut bits = true;
    for b in 0..512 {
        let mut t = s;
        t[b] ^= 1 << (b % 8);
        bits &= decode(&k, 1, &t).is_none();
    }
    let record = decode(&k, 1, &s) == Some(full) && bits && decode(&other, 1, &s).is_none() && decode(&k, 0, &s).is_none() && key(None).is_none();

    // an old record with another owner key
    let forged = Anchor { owner: Some(*thief.pk), owner_gen: 9, seq: 40, ..old };
    let mut m = mem();
    let other_form = mirror_old(&mut m, 0, &old) && mirror_old(&mut m, 0, &forged) && super::load(&m, 0).is_some_and(|a| a.owner == Some(*thief.pk));
    let mut m = mem();
    let mut fine = mirror_old(&mut m, 0, &old) && migrate(&mut m, 0, &k, old).is_some_and(|r| r.old_too && r.note == 8);
    let kk = Some(&k);
    let Load::Found(cur, false) = load(&m, 0, kk) else { return say(false, [record, other_form, fine, false, false, false, false, false]) };
    fine &= cur.a == Anchor { seq: 9, ..old } && cur.migrated && compare(&cur, &load_old(&m, 0)) == Copy2::Same;
    fine &= mirror_old(&mut m, 0, &forged) && compare(&cur, &load_old(&m, 0)) == Copy2::Foreign && plan(kk, load(&m, 0, kk), load_old(&m, 0), Journal::Noted(8), true, true, true) == Plan::Use(cur);
    // the foreign one had a higher number: after the repair an older image finds the right owner again
    fine &= mirror_old(&mut m, 0, &cur.a) && load_old(&m, 0) == Load::Found(cur.a, false) && super::load(&m, 0) == Some(cur.a);
    // also when it has a number just below ours
    let near = Load::Found(Anchor { owner: Some(*thief.pk), seq: cur.a.seq - 1, ..cur.a }, false);
    fine &= compare(&cur, &near) == Copy2::Foreign;
    // also in the lower half, under ours
    let mut b = mem();
    b.s = m.s;
    b.s[0] = super::encode(&Anchor { owner: Some(*thief.pk), seq: 2, ..old });
    fine &= load_old(&b, 0) == Load::Found(cur.a, true) && compare(&cur, &load_old(&b, 0)) == Copy2::Foreign;
    // the other half cannot be read: ours is written all the same, and that is not called done
    b.dead = Some(0);
    fine &= !mirror_old(&mut b, 0, &Anchor { policy_floor: 9, seq: 11, ..cur.a }) && super::load(&b, 0).is_some_and(|a| a.seq == 11);
    // the step back: the older image counts on, its owner stays, and a later change of the key still reaches it
    let mut b = mem();
    b.s = m.s;
    fine &= mirror_old(&mut b, 0, &Anchor { seq: 10, policy_floor: 8, ..cur.a }) && mirror_old(&mut b, 0, &Anchor { seq: 13, policy_floor: 9, ..cur.a });
    let turned = Anchor4 { a: Anchor { owner: Some(*o2.pk), owner_gen: 3, ..cur.a }, order: [7; 32], ..cur };
    let after = store(&mut b, 0, &k, cur.a.seq, turned, true);
    fine &= after.is_some_and(|w| w.old_too && (w.r.a.seq, w.note) == (11, 10) && super::load(&b, 0).is_some_and(|a| a.owner == Some(*o2.pk) && a == w.r.a));
    let note = Journal::Noted(after.map_or(u64::MAX, |w| w.note));
    // one half that is damaged or erased does not bring the key before it back, whichever it is, and the note fits the half
    // that is left; both halves older than the note are refused
    for (half, erased) in [(2, false), (3, false), (2, true), (3, true)] {
        let mut t = mem();
        t.s = b.s;
        t.s[half][40] ^= 1;
        if erased {
            t.s[half] = [0; 512];
        }
        fine &= matches!(load(&t, 0, kk), Load::Found(r, true) if r.a.owner == Some(*o2.pk) && plan(kk, load(&t, 0, kk), Load::Fresh, note, true, true, true) == Plan::Use(r));
    }
    fine &= matches!(plan(kk, load(&m, 0, kk), load_old(&m, 0), note, true, true, true), Plan::Locked(_));
    // a number that leaves no room to count on is not taken over
    let mut h = mem();
    let high = Anchor { seq: u64::MAX - 1, ..old };
    fine &= mirror_old(&mut h, 0, &high) && migrate(&mut h, 0, &k, high).is_some_and(|w| w.old_too && (w.r.a.seq, w.note) == (2, 1) && super::load(&h, 0) == Some(w.r.a));

    // the states, with the older half where the newer one is damaged or cannot be read
    let c2 = store(&mut m, 0, &k, cur.a.seq, Anchor4 { a: Anchor { policy_floor: 6, ..cur.a }, ..cur }, false);
    let mut states = c2.is_some_and(|w| load(&m, 0, kk) == Load::Found(w.r, false) && w.r.a.seq == 10);
    m.dead = Some(2);
    states &= load(&m, 0, kk) == Load::Found(cur, true);
    m.dead = None;
    m.s[2][30] ^= 1;
    states &= load(&m, 0, kk) == Load::Found(cur, true);
    m.s[3][30] ^= 1;
    states &= load(&m, 0, kk) == Load::Invalid;
    m.dead = Some(3);
    states &= load(&m, 0, kk) == Load::Unreadable && load(&mem(), 0, kk) == Load::Fresh;
    let one = { let mut x = mem(); x.s[3] = s; x };
    states &= load(&one, 0, Some(&other)) == Load::Torn && load(&one, 0, None) == Load::Torn && load(&{ let mut x = mem(); x.s[2] = [0x5a; 512]; x }, 0, kk) == Load::Fresh;

    // the decision at the start
    let (f, n, t) = (Load::Found(full, false), Load::<Anchor4>::Fresh, Load::<Anchor4>::Torn);
    let locked = |p: Plan| matches!(p, Plan::Locked(_));
    let fo = Load::Found(old, false);
    use Journal::{Damaged, Empty, NoNote, Noted};
    let go = |new, old, j| plan(kk, new, old, j, true, true, true);
    let choose = plan(None, n, fo, Empty, true, true, true) == Plan::Unprotected
        // both halves erased: a journal that is there says that there was a secret
        && locked(plan(None, n, Load::Found(forged, false), NoNote, true, true, true))
        // no secret in this start, on a device that has the new record: never back to the old one
        && locked(plan(None, load(&one, 0, None), Load::Found(forged, false), NoNote, true, true, true))
        && locked(plan(None, n, Load::Found(forged, false), Noted(8), true, true, true))
        && go(n, fo, NoNote) == Plan::Migrate(old)
        && go(n, fo, Empty) == Plan::Migrate(old)
        && plan(kk, n, fo, NoNote, false, true, true) == Plan::UseOld(old)
        && plan(kk, n, fo, NoNote, true, false, true) == Plan::UseOld(old)
        && go(n, Load::Fresh, Empty) == Plan::New
        && plan(kk, n, Load::Fresh, NoNote, true, true, false) == Plan::New
        // no record and a foreign old one in its place; nothing left but the journal
        && locked(go(n, Load::Found(forged, false), Noted(8)))
        && locked(go(n, Load::Found(forged, false), Damaged))
        && locked(go(n, Load::Fresh, NoNote)) && locked(go(n, Load::Fresh, Noted(8))) && locked(go(n, Load::Fresh, Damaged))
        // a cut in the very first write: once more from the old one. With a note it cannot be that
        && go(t, fo, NoNote) == Plan::Migrate(old) && locked(go(t, fo, Noted(8))) && go(t, Load::Fresh, Empty) == Plan::New && locked(go(t, Load::Fresh, NoNote)) && locked(go(t, Load::Fresh, Damaged))
        && go(f, fo, Damaged) == Plan::Use(full)
        && locked(go(n, Load::Invalid, NoNote)) && locked(go(n, Load::Torn, NoNote)) && locked(go(n, Load::Unreadable, NoNote))
        && locked(go(Load::Invalid, fo, NoNote)) && locked(go(Load::Unreadable, fo, NoNote));

    // the power goes at every write of the move and of two changes of the owner after it, between two writes and in the middle
    // of one. An older image that starts next finds a whole record with an owner of this device, before any repair; the
    // device itself goes on with the owner it was told, and repairs the old form
    let o3 = kp(0x66);
    let mut cut = true;
    for (left, torn) in (0..=14u32).flat_map(|l| [(l, false), (l, true)]) {
        let mut m = mem();
        // as an image before this one leaves it: one half only
        m.s[1] = super::encode(&old);
        (m.left, m.torn) = (left, torn);
        let mut told = old.owner;
        let mut r = migrate(&mut m, 0, &k, old).map(|w| w.r);
        for (who, gen) in [(*o2.pk, 3), (*o3.pk, 4)] {
            r = r.and_then(|r| store(&mut m, 0, &k, r.a.seq, Anchor4 { a: Anchor { owner: Some(who), owner_gen: gen, ..r.a }, order: [gen as u8; 32], ..r }, true)).map(|w| w.r);
            told = r.map_or(told, |r| r.a.owner);
        }
        cut &= left != 14 || told == Some(*o3.pk);
        (m.left, m.torn) = (u32::MAX, false);
        cut &= super::load(&m, 0).is_some_and(|a| a.key == old.key && [old.owner, Some(*o2.pk), Some(*o3.pk)].contains(&a.owner) && (a.policy_floor, a.cfg) == (old.policy_floor, old.cfg));
        let used = match go(load(&m, 0, kk), load_old(&m, 0), NoNote) {
            Plan::Migrate(a) => migrate(&mut m, 0, &k, a).map(|w| w.r),
            Plan::Use(r) => Some(r),
            _ => None,
        };
        cut &= used.is_some_and(|u| u.a.owner == told && (u.a.key, u.a.policy_floor, u.a.cfg) == (old.key, old.policy_floor, old.cfg)
            && (compare(&u, &load_old(&m, 0)) == Copy2::Same || mirror_old(&mut m, 0, &u.a)) && super::load(&m, 0) == Some(u.a));
    }

    // the vendor key changes only by an order of the vendor key in force
    let (p1, p2) = (*v1.pk, *v2.pk);
    let base = Anchor4 { vendor_gen: 1, ..full };
    let vm = vendor_msg(&p1, &p2, 2);
    let (vs, vp) = (sign(&v1, &vm), sign(&v2, &vm));
    let got = change_vendor(&base, &p1, &p2, 2, &vs, &vp);
    let vendor = got.is_ok_and(|g| g.a == Anchor { key: Some(p2), ..base.a } && g.vendor_gen == 2 && g.order != base.order && change_vendor(&g, &p1, &p2, 2, &vs, &vp) == Err(OrderErr::OtherKey))
        && change_vendor(&base, &p1, &p2, 2, &sign(&thief, &vm), &vp) == Err(OrderErr::BadOrder)
        && change_vendor(&base, &p1, &p2, 2, &sign(&o1, &vm), &vp) == Err(OrderErr::BadOrder)
        && change_vendor(&base, &p1, &p2, 2, &vs, &sign(&thief, &vm)) == Err(OrderErr::BadProof)
        && change_vendor(&base, &p1, &p2, 3, &vs, &vp) == Err(OrderErr::BadOrder)
        && change_vendor(&base, &p1, &p2, 1, &vs, &vp) == Err(OrderErr::StaleGeneration)
        && change_vendor(&base, &p1, &o1.pk, 2, &vs, &vp) == Err(OrderErr::SameKey)
        && change_vendor(&Anchor4 { a: Anchor { key: None, ..base.a }, ..base }, &p1, &p2, 2, &vs, &vp) == Err(OrderErr::NoKey);

    // the owner key: the same, and only on the device that the order names
    let (q2, dev) = (*o2.pk, [0x77u8; 16]);
    let om = owner_msg(&dev, &o1.pk, &q2, 3);
    let (os, op) = (sign(&o1, &om), sign(&o2, &om));
    let owner = change_owner(&full, &dev, &q2, 3, &os, &op).is_ok_and(|g| g.a == Anchor { owner: Some(q2), owner_gen: 3, ..old })
        && change_owner(&full, &[0x78; 16], &q2, 3, &os, &op) == Err(OrderErr::BadOrder)
        && change_owner(&full, &dev, &q2, 3, &sign(&v1, &om), &op) == Err(OrderErr::BadOrder)
        && change_owner(&full, &dev, &q2, 3, &os, &sign(&o2, &super::enroll_msg(&q2))) == Err(OrderErr::BadProof)
        && change_owner(&full, &dev, &q2, 2, &os, &op) == Err(OrderErr::StaleGeneration);
    let mut weak = [0xffu8; 32];
    (weak[0], weak[31]) = (0xec, 0x7f);
    // the same order twice, and a device that does not know its number
    let owner = owner && change_owner(&full, &dev, &q2, 3, &os, &op).is_ok_and(|g| change_owner(&g, &dev, &q2, 3, &os, &op) == Err(OrderErr::SameKey))
        && change_owner(&full, &[0; 16], &q2, 3, &os, &op) == Err(OrderErr::NoDevice)
        && change_owner(&full, &dev, &weak, 3, &os, &op) == Err(OrderErr::WeakKey);
    // the form that Mission Control signs today: taken, with the same rules
    let (m1, pr) = (super::rotate_msg(&q2, 3), sign(&o2, &super::enroll_msg(&q2)));
    let owner = owner && change_owner(&full, &dev, &q2, 3, &sign(&o1, &m1), &pr).is_ok_and(|g| g.a == Anchor { owner: Some(q2), owner_gen: 3, ..old } && g.order != full.order)
        && change_owner(&full, &dev, &q2, 3, &sign(&v1, &m1), &pr) == Err(OrderErr::BadOrder)
        && change_owner(&full, &dev, &q2, 3, &sign(&o1, &super::rotate_msg(&q2, 4)), &pr) == Err(OrderErr::BadOrder)
        && change_owner(&full, &dev, &q2, 3, &sign(&o1, &m1), &op) == Err(OrderErr::BadProof)
        && change_owner(&full, &dev, &q2, 2, &sign(&o1, &super::rotate_msg(&q2, 2)), &pr) == Err(OrderErr::StaleGeneration);
    say(true, [record, other_form, fine, states, choose, cut, vendor, owner])
}
fn say(ran: bool, c: [bool; 8]) -> bool {
    let pass = ran && c.iter().all(|&x| x);
    arch_aarch64::_print(format_args!(
        " [P-anchor4] {} — the trust record with a MAC of this device: every field comes back, a flipped bit in any byte, another device and the other place are refused={} | an old record with another owner is set up for the test={} and a record without this device's MAC is reported, not taken={} | damaged and unreadable are not \"new\", the older half still counts={} | the decision at the start, locked when the journal knows more than the card={} | power cut at every write of the move: owner, vendor and floors stay, for the older image too={} | vendor key: only by an order of the vendor key in force, signed by the new one too={} | owner key: the same, and for this device only={}\n",
        if pass { "PASS" } else { "FAIL" }, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]));
    pass
}
