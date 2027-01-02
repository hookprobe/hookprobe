// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Which of the two trust records decides in this start, and every later change of it (`v4` has the rules).
//!
//! The order is always: the record first, then the note in the owner journal ([`take_note`]; the journal is opened later than
//! the record is read, and nothing else is written to it before the note). A cut between the two leaves a record without a
//! note, and the next start writes the note.

use super::{decide, v4, Anchor, CfgGens, Decision};
use hal::BlockDev;

/// How the trust record of this device is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// With the MAC of this device.
    Ours,
    /// The old record decides, and why.
    Old(&'static str),
    /// Nothing decides: forwarding and the built-in protection go on with the defaults of the image, nothing new is taken,
    /// and what is stored (configuration, owner journal, both records) stays as it is for the start that can read it.
    Locked(&'static str),
}
static mut KEPT: Kept = Kept::Old("not read yet");
/// The number for the note that is still to be written.
static mut NOTE: Option<u64> = None;

pub fn kept() -> Kept {
    unsafe { KEPT }
}
/// Why this device takes no key, configuration, pack or image in this start.
pub fn locked() -> Option<&'static str> {
    match kept() {
        Kept::Locked(why) => Some(why),
        _ => None,
    }
}
/// Self-tests: as if this start had found `k`. Returns what it was.
#[cfg(not(feature = "cm5"))]
pub fn test_kept(k: Kept) -> Kept {
    unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(KEPT), k) }
}
/// The note that the owner journal is to get now.
pub fn take_note() -> Option<u64> {
    unsafe { (*core::ptr::addr_of_mut!(NOTE)).take() }
}

/// No point of the curve has this y, so no signature fits it. In force when the device is locked and its image brings no key:
/// "no key" would mean that unsigned files are good.
pub const NOBODY: [u8; 32] = {
    let mut k = [0; 32];
    k[0] = 2;
    k
};

pub struct Start {
    pub dec: Decision,
    pub rec: Option<Anchor>,
    /// A key that is new here is on the card now.
    pub wrote: bool,
    /// Something at the other copy that nobody of us wrote.
    pub odd: bool,
}

const TRIAL: &str = "this image is not confirmed yet";
/// The old record. A first key is written only by a committed image (`settled`): one on trial uses its own key for this start.
fn old(d: &mut dyn BlockDev, lo: u64, image: Option<[u8; 32]>, settled: bool, why: &'static str) -> Start {
    unsafe { KEPT = Kept::Old(why) };
    let rec = super::load(d, lo);
    let dec = decide(rec.and_then(|a| a.key), image);
    let wrote = settled && matches!(dec, Decision::Pin(k) if super::store(d, lo, rec, Anchor { key: Some(k), ..rec.unwrap_or(NEW) }));
    Start { dec, rec, wrote, odd: false }
}
const NEW: Anchor = Anchor { key: None, policy_floor: 0, seq: 0, owner: None, owner_gen: 0, cfg: CfgGens::ZERO };

/// There is no data partition, or it cannot be read. An image that has the device's secret (`hboot`: it is always
/// installed with that partition) is locked; a bench image without one goes on as before.
#[cfg_attr(not(all(feature = "cm5", feature = "p15-write")), allow(dead_code))]
pub fn no_card(image: Option<[u8; 32]>) -> Decision {
    if cfg!(all(feature = "cm5", not(feature = "hboot"))) {
        unsafe { KEPT = Kept::Old("there is no data partition") };
        return decide(None, image);
    }
    unsafe { KEPT = Kept::Locked("the data partition is missing or cannot be read") };
    Decision::Locked(image.unwrap_or(NOBODY))
}

/// The start. `settled` = this image is committed; `other_keeps` = the image in the other slot keeps the note.
#[optimize(size)] pub fn start(d: &mut dyn BlockDev, lo: u64, k: Option<&[u8; 32]>, image: Option<[u8; 32]>, says: v4::Journal, settled: bool, other_keeps: bool) -> Start {
    unsafe { NOTE = None };
    let (new, before) = (v4::load(d, lo, k), v4::load_old(d, lo));
    let plan = v4::plan(k, new, before, says, settled, other_keeps, image.is_some());
    let (mut r, mut saved, mut odd) = match (plan, k) {
        (v4::Plan::Locked(why), _) => {
            unsafe { KEPT = Kept::Locked(why) };
            return Start { dec: Decision::Locked(image.unwrap_or(NOBODY)), rec: None, wrote: false, odd: false };
        }
        (v4::Plan::Unprotected, _) | (_, None) => return old(d, lo, image, settled, if settled { "this device has no secret" } else { TRIAL }),
        (v4::Plan::UseOld(_), _) => return old(d, lo, image, settled, if settled { "the image in the other slot is older" } else { TRIAL }),
        // the image before this one would not find what is written now, and an owner it enrols would not be in there (the old
        // record still takes what an accepted file or the owner changes)
        (v4::Plan::New, _) if !settled => {
            let s = old(d, lo, image, settled, TRIAL);
            // no key yet, but "this device is in use". Three tries
            let _ = s.rec.is_some() || (0..3).any(|_| super::store(d, lo, None, NEW));
            return s;
        }
        (v4::Plan::New, Some(k)) => match v4::store(d, lo, k, 0, v4::Anchor4 { a: Anchor { key: image, ..NEW }, vendor_gen: 0, svn_floor: 0, order: [0; 32], migrated: false }, true) {
            Some(s) => (s.r, Some(s), false),
            None => return old(d, lo, image, settled, "the new record could not be written"),
        },
        (v4::Plan::Migrate(a), Some(k)) => match v4::migrate(d, lo, k, a) {
            Some(s) => (s.r, Some(s), false),
            None => return old(d, lo, image, settled, "the new record could not be written"),
        },
        (v4::Plan::Use(r), Some(k)) => {
            let side = v4::compare(&r, &before);
            let half = matches!(new, v4::Load::Found(_, true));
            let saved = if half { v4::store(d, lo, k, r.a.seq, r, true) } else { None };
            if !half && side != v4::Copy2::Same {
                v4::mirror_old(d, lo, &r.a);
            }
            (saved.map_or(r, |s| s.r), saved, half || side == v4::Copy2::Foreign)
        }
    };
    unsafe { KEPT = Kept::Ours };
    let mut dec = decide(r.a.key, image);
    // the very first record of all was just written with the key of the image
    let mut wrote = false;
    if plan == v4::Plan::New {
        (dec, wrote) = (decide(None, image), image.is_some());
    } else if let (Decision::Pin(key), Some(k), true) = (dec, k, settled) {
        if let Some(s) = v4::store(d, lo, k, r.a.seq, v4::Anchor4 { a: Anchor { key: Some(key), ..r.a }, ..r }, true) {
            (r, saved, wrote) = (s.r, Some(s), true);
        }
    }
    odd |= saved.is_some_and(|s| !s.old_too);
    // without a change the other half can be one number behind, and it is as good
    let note = saved.map(|s| s.note).or_else(|| (!matches!(says, v4::Journal::Noted(_))).then(|| r.a.seq.saturating_sub(1)));
    unsafe { NOTE = note };
    Start { dec, rec: Some(r.a), wrote, odd }
}

/// The record in force, as it is on the card.
pub fn read(d: &dyn BlockDev, lo: u64, k: Option<&[u8; 32]>) -> Result<Option<Anchor>, &'static str> {
    match kept() {
        Kept::Locked(why) => Err(why),
        Kept::Old(_) => Ok(super::load(d, lo)),
        Kept::Ours => match v4::load(d, lo, k) {
            v4::Load::Found(r, _) => Ok(Some(r.a)),
            _ => Err("the trust record cannot be read"),
        },
    }
}

/// Write `next` as the record after the one on the card. `key` = it changes a key: both halves, and a note.
pub fn save(d: &mut dyn BlockDev, lo: u64, k: Option<&[u8; 32]>, next: Anchor, key: bool) -> bool {
    match (kept(), k) {
        (Kept::Locked(_), _) | (Kept::Ours, None) => false,
        (Kept::Old(_), _) => {
            let prev = super::load(d, lo);
            super::store(d, lo, prev, next)
        }
        (Kept::Ours, Some(k)) => match v4::load(d, lo, Some(k)) {
            v4::Load::Found(r, _) => put(d, lo, k, r.a.seq, v4::Anchor4 { a: next, ..r }, key),
            _ => false,
        },
    }
}
fn put(d: &mut dyn BlockDev, lo: u64, k: &[u8; 32], seq: u64, next: v4::Anchor4, key: bool) -> bool {
    let Some(s) = v4::store(d, lo, k, seq, next, key) else { return false };
    if key {
        unsafe { NOTE = Some(s.note) };
    }
    true
}

/// Enrol (`rotate` = None) or change the owner key. Returns the record that is on the card now.
pub fn set_owner(d: &mut dyn BlockDev, lo: u64, k: Option<&[u8; 32]>, device: &[u8; 16], fresh: Anchor, (key, proof): (&[u8; 32], &[u8; 64]), rotate: Option<(u64, [u8; 64])>) -> Result<Anchor, &'static str> {
    const FAILED: &str = "anchor write / readback failed — nothing changed";
    let cur = match read(d, lo, k)? {
        // the first key of all waits, also when there is a record without one
        cur if kept() == Kept::Old(TRIAL) && cur.is_none_or(|a| a.key.is_none() && a.owner.is_none()) => {
            return Err("this image is not confirmed yet: restart the device after the update is confirmed, then enrol");
        }
        Some(a) => a,
        None => fresh,
    };
    let next = match rotate {
        None => super::check_enroll(cur, key, proof).map_err(super::owner_err)?,
        Some((gen, sig)) if kept() != Kept::Ours => super::check_rotate(cur, key, gen, &sig, proof).map_err(super::owner_err)?,
        // the order names this device and the key before it, or it is the form of before, behind an envelope that does
        Some((gen, sig)) => {
            let (v4::Load::Found(r, _), Some(k)) = (v4::load(d, lo, k), k) else { return Err("the trust record cannot be read") };
            let next = v4::change_owner(&r, device, key, gen, &sig, proof).map_err(v4::order_err)?;
            return if put(d, lo, k, r.a.seq, next, true) { Ok(next.a) } else { Err(FAILED) };
        }
    };
    if save(d, lo, k, next, true) { Ok(next) } else { Err(FAILED) }
}

/// `[P-anchor-start]`: the start on a card, with a real owner journal beside the record.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use super::v4::Journal as Says;
    use crate::ownerjournal as oj;
    /// Sectors 0..8 = the trust records, 8..24 = the journal; `left` = writes until the power goes.
    #[derive(Clone)]
    struct Card {
        s: [[u8; 512]; 24],
        left: u32,
    }
    impl BlockDev for Card {
        fn block_count(&self) -> u64 {
            24
        }
        fn read_block(&self, lba: u64, b: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            *b = *self.s.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, b: &[u8; 512]) -> Result<(), hal::BlockErr> {
            self.left = self.left.checked_sub(1).ok_or(hal::BlockErr::OutOfRange)?;
            *self.s.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *b;
            Ok(())
        }
    }
    const J: (u64, u64) = (8, 24);
    const SRK: [u8; 32] = [3; 32];
    const DEVICE: [u8; 16] = [0x77; 16];
    let saved = (kept(), take_note());
    let kp = |b: u8| ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new([b; 32]));
    let sign = |p: &ed25519_compact::KeyPair, m: &[u8]| -> [u8; 64] { *p.sk.sign(m, Some(ed25519_compact::Noise::from_slice(&[5u8; 16]).unwrap())) };
    let (vendor, o1, o2, thief) = (kp(0x61), kp(0x63), kp(0x64), kp(0x65));
    let image = Some(*vendor.pk);
    let key = v4::key(Some(&SRK));
    let k = key.as_ref();
    let card = || Card { s: [[0; 512]; 24], left: u32::MAX };
    let look = |c: &Card| oj::Journal::look(c, J.0, J.1, Some(&SRK));
    // one start as the kernel does it: the record, the journal, the note first, then something else for the journal
    let boot = |c: &mut Card, settled: bool, keeps: bool| -> Start {
        let says = look(c);
        let s = start(c, 0, k, image, says, settled, keeps);
        let mut j = oj::Journal::new(J.0, J.1, &SRK);
        j.replay(&*c);
        if let Some(n) = take_note() {
            let _ = j.append(c, oj::anchor_note_rec(n));
        }
        s
    };
    let busy = |c: &mut Card, n: u8| {
        let mut j = oj::Journal::new(J.0, J.1, &SRK);
        j.replay(&*c);
        (0..n).all(|i| j.append(c, oj::rec(oj::Kind::ShieldBlock, oj::OP_SET, &[b'a' + i % 8, b'.', b'x'], 1, b"test")).is_ok())
    };
    let own = |c: &mut Card, who: &ed25519_compact::KeyPair, rot: Option<(u64, [u8; 64])>, proof: [u8; 64]| {
        let r = set_owner(c, 0, k, &DEVICE, NEW, (&who.pk, &proof), rot);
        let mut j = oj::Journal::new(J.0, J.1, &SRK);
        j.replay(&*c);
        if let Some(n) = take_note() {
            let _ = j.append(c, oj::anchor_note_rec(n));
        }
        r
    };

    // a new device: record and note at the first start, then the owner, the note follows; the next start is quiet
    let mut c = card();
    let first = boot(&mut c, true, true);
    let mut fresh = first.dec == Decision::Pin(*vendor.pk) && first.wrote && kept() == Kept::Ours && look(&c) == Says::Noted(1);
    fresh &= own(&mut c, &o1, None, sign(&o1, &super::enroll_msg(&o1.pk))).is_ok_and(|a| a.owner == Some(*o1.pk)) && look(&c) == Says::Noted(3);
    fresh &= busy(&mut c, 3);
    let whole = c.clone();
    let next = boot(&mut c, true, true);
    fresh &= next.dec == Decision::Keep(*vendor.pk) && next.rec.is_some_and(|a| a.owner == Some(*o1.pk)) && !next.odd && c.s == whole.s;
    // floors change one half only and need no note
    fresh &= save(&mut c, 0, k, Anchor { policy_floor: 9, ..next.rec.unwrap_or(NEW) }, false) && take_note().is_none() && boot(&mut c, true, true).rec.is_some_and(|a| a.policy_floor == 9);

    // the note goes through compactions and through a "start over"
    let mut j = oj::Journal::new(J.0, J.1, &SRK);
    j.replay(&c);
    let (e, _) = (j.epoch(), j.append(&mut c, oj::rec(oj::Kind::ShieldBlock, oj::OP_CLEAR, b"*", 0, b"test")));
    let note = busy(&mut c, 40) && look(&c) == Says::Noted(3) && {
        let mut j = oj::Journal::new(J.0, J.1, &SRK);
        j.replay(&c);
        j.epoch() > e && oj::anchor_note() == Some(3)
    };

    // a device in use before this record: on trial and beside an older image nothing is written; then it moves once
    let mut d = card();
    unsafe { KEPT = Kept::Old("test") };
    let before = Anchor { key: image, policy_floor: 5, owner: Some(*o1.pk), owner_gen: 2, ..NEW };
    let mut moved = super::store(&mut d, 0, None, before) && busy(&mut d, 3);
    let same = |a: Option<Anchor>| a.is_some_and(|a| Anchor { seq: 0, ..a } == before);
    for (settled, keeps) in [(false, true), (true, false)] {
        let was = d.clone();
        let s = boot(&mut d, settled, keeps);
        moved &= same(s.rec) && matches!(kept(), Kept::Old(_)) && d.s == was.s;
    }
    // the key of an image on trial is good for that start and is not kept: it can be taken back
    let mut t = card();
    let s = boot(&mut t, false, true);
    let bare = |c: &Card| super::load(c, 0).is_some_and(|a| Anchor { seq: 0, ..a } == NEW);
    moved &= s.dec == Decision::Pin(*vendor.pk) && !s.wrote && own(&mut t, &o1, None, sign(&o1, &super::enroll_msg(&o1.pk))).is_err() && bare(&t);
    // such a start can have filled the journal, can be one of several, and the power can go in it: the next one is not locked,
    // and the first confirmed one keeps the key
    for left in 0..3 {
        let mut c = Card { left, ..card() };
        let _ = boot(&mut c, false, true);
        c.left = u32::MAX;
        moved &= boot(&mut c, false, true).dec == Decision::Pin(*vendor.pk) && bare(&c) && busy(&mut c, 2);
        moved &= boot(&mut c, false, true).dec == Decision::Pin(*vendor.pk) && locked().is_none();
        let s = boot(&mut c, true, true);
        moved &= s.dec == Decision::Pin(*vendor.pk) && s.wrote && kept() == Kept::Ours && matches!(look(&c), Says::Noted(_));
        moved &= own(&mut c, &o1, None, sign(&o1, &super::enroll_msg(&o1.pk))).is_ok() && boot(&mut c, true, true).dec == Decision::Keep(*vendor.pk);
    }
    let old = d.clone();
    let s = boot(&mut d, true, true);
    moved &= same(s.rec) && kept() == Kept::Ours && look(&d) == Says::Noted(2) && super::load(&d, 0).is_some_and(|a| same(Some(a)));

    // the power goes at every write of that start: the next one has the same owner, the record and the note
    let mut cut = true;
    for left in 0..8 {
        let mut c = Card { left, ..old.clone() };
        cut &= same(boot(&mut c, true, true).rec);
        c.left = u32::MAX;
        cut &= same(boot(&mut c, true, true).rec) && kept() == Kept::Ours && matches!(look(&c), Says::Noted(_)) && busy(&mut c, 2);
        cut &= same(boot(&mut c, true, true).rec) && kept() == Kept::Ours;
    }

    // a foreign old record beside ours counts for nothing; ours missing = locked, with
    // the note, and also when the journal is damaged in the middle. Locked: no key, no floor, no owner, and nothing unsigned
    let forged = Anchor { owner: Some(*thief.pk), owner_gen: 9, ..before };
    let mut f = d.clone();
    let mut alien = super::store(&mut f, 0, super::load(&d, 0), forged);
    let s = boot(&mut f, true, true);
    alien &= same(s.rec) && s.odd && super::load(&f, 0).is_some_and(|a| a.owner == Some(*o1.pk));
    let mut shut = true;
    for journal in [false, true] {
        let mut f = d.clone();
        (f.s[2], f.s[3]) = ([0; 512], [0; 512]);
        if journal {
            f.s[8][REC_MID] ^= 1; // the first record after the head; the note and others stand behind it
        }
        shut &= super::store(&mut f, 0, super::load(&d, 0), forged);
        let was = f.clone();
        let s = boot(&mut f, true, true);
        shut &= s.dec == Decision::Locked(*vendor.pk) && s.rec.is_none() && locked().is_some() && f.s == was.s;
        shut &= !save(&mut f, 0, k, before, true) && read(&f, 0, k).is_err() && own(&mut f, &thief, None, sign(&thief, &super::enroll_msg(&thief.pk))).is_err() && f.s == was.s;
        // the journal is the witness: it takes nothing now, and the configuration in the store verifies with no key
        let mut j = oj::Journal::new(J.0, J.1, &SRK);
        j.shut = true;
        j.replay(&f);
        shut &= j.append(&mut f, oj::rec(oj::Kind::ShieldBlock, oj::OP_SET, b"x.x", 1, b"test")).is_err() && j.wipe(&mut f).is_err() && f.s == was.s;
        shut &= crate::policysig::config_keys(false) == [Some(NOBODY), None];
        let none = start(&mut f, 0, k, None, look(&was), true, true);
        shut &= none.dec.effective() == Some(NOBODY) && !super::ed_ok(&NOBODY, b"x", &sign(&thief, b"x"));
    }

    // no data partition: locked, with and without a key in the image
    unsafe { KEPT = Kept::Old("test") };
    shut &= no_card(image) == Decision::Locked(*vendor.pk) && locked().is_some() && no_card(None) == Decision::Locked(NOBODY);
    // a head that is not ours beside a good one: a note in the good one counts, without a note it can be the newer one
    let mut f = d.clone();
    f.s[16][..8].copy_from_slice(&d.s[8][..8]);
    shut &= look(&f) == look(&d) && matches!(look(&d), Says::Noted(_));
    let mut f = old.clone();
    shut &= look(&f) == Says::NoNote;
    f.s[16][..8].copy_from_slice(&old.s[8][..8]);
    shut &= look(&f) == Says::Damaged;

    // the owner's order names this device; one for another device counts for nothing. The form of before, which Mission
    // Control signs, counts too: its route has checked an envelope for this device and this start
    let mut c = d.clone();
    let _ = boot(&mut c, true, true);
    let m2 = v4::owner_msg(&DEVICE, &o1.pk, &o2.pk, 3);
    let other = v4::owner_msg(&[0x78; 16], &o1.pk, &o2.pk, 3);
    let m1 = super::rotate_msg(&o2.pk, 3);
    let order = own(&mut c, &o2, Some((3, sign(&thief, &m1))), sign(&o2, &super::enroll_msg(&o2.pk))).is_err()
        && {
            let mut c = c.clone();
            own(&mut c, &o2, Some((3, sign(&o1, &m1))), sign(&o2, &super::enroll_msg(&o2.pk))).is_ok_and(|a| (a.owner, a.owner_gen) == (Some(*o2.pk), 3))
                && boot(&mut c, true, true).rec.is_some_and(|a| a.owner == Some(*o2.pk))
        }
        && own(&mut c, &o2, Some((3, sign(&o1, &other))), sign(&o2, &other)).is_err()
        && own(&mut c, &o2, Some((3, sign(&thief, &m2))), sign(&o2, &m2)).is_err()
        && look(&c) == Says::Noted(2)
        && own(&mut c, &o2, Some((3, sign(&o1, &m2))), sign(&o2, &m2)).is_ok_and(|a| (a.owner, a.owner_gen) == (Some(*o2.pk), 3))
        && look(&c) == Says::Noted(4)
        && boot(&mut c, true, true).rec.is_some_and(|a| a.owner == Some(*o2.pk))
        // the two halves of before, put back: older than the note
        && {
            (c.s[2], c.s[3]) = (d.s[2], d.s[3]);
            boot(&mut c, true, true).rec.is_none() && locked().is_some()
        };

    // without a secret: as before, and it says so; a device whose secret cannot be read in this start is locked
    let mut c = card();
    let s = start(&mut c, 0, None, image, oj::Journal::look(&card(), J.0, J.1, None), true, true);
    let bare = s.dec == Decision::Pin(*vendor.pk) && s.wrote && matches!(kept(), Kept::Old(_)) && super::load(&c, 0).is_some()
        // an image on trial enrols nobody there either, so its key is not kept
        && { let mut t = card(); start(&mut t, 0, None, image, oj::Journal::look(&card(), J.0, J.1, None), false, true);
             set_owner(&mut t, 0, None, &DEVICE, Anchor { key: image, ..NEW }, (&o1.pk, &sign(&o1, &super::enroll_msg(&o1.pk))), None).is_err() && super::load(&t, 0).is_none() }
        && { let says = oj::Journal::look(&d, J.0, J.1, None); let s = start(&mut d, 0, None, image, says, true, true); s.rec.is_none() && locked().is_some() };

    oj::clear();
    unsafe { (KEPT, NOTE) = saved };
    let pass = fresh && note && moved && cut && alien && shut && order && bare;
    arch_aarch64::_print(format_args!(
        " [P-anchor-start] {} — which trust record decides: a new device gets record and note at once, the owner follows, a quiet start writes nothing={} | the note goes through compactions and a start over={} | nothing moves on trial or beside an older image, then once={} | power cut at every write of that start={} | a foreign old record counts for nothing and is replaced={} | ours missing, journal whole or damaged, or no data partition: locked, nothing is taken or written, no file is good={} | the owner's order names this device, the form of before is taken too, and old halves put back are refused={} | no secret: as before, and locked if there was one={}\n",
        if pass { "PASS" } else { "FAIL" }, fresh, note, moved, cut, alien, shut, order, bare));
    pass
}
/// Inside the first record behind the journal's head, in the same sector.
#[cfg(not(feature = "cm5"))]
const REC_MID: usize = crate::ownerjournal::REC_LEN + 40;
