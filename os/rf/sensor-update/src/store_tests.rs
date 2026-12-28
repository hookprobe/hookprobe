// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The copies byte by byte, and every place a write can be cut.

use super::*;

/// Numbers that look random and are the same on every machine.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
    /// A state this crate could have written.
    fn state(&mut self) -> Stored {
        let active = self.next(2) as u8;
        let trial = (self.next(2) == 0).then(|| Trial { slot: 1 - active, starts_left: self.next(256) as u8, offered: self.next(1 << 32) as u32 });
        let unproven = trial.is_some() || self.next(2) == 0;
        Stored { active, floor: self.next(1 << 32) as u32, trial, unproven }
    }
    fn seq(&mut self) -> u32 {
        1 + self.next((1 << 32) - 2) as u32
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// A copy with these 20 bytes and the checksum that fits them, whatever they say.
fn summed(body: [u8; BODY]) -> [u8; COPY_LEN] {
    let mut out = [0u8; COPY_LEN];
    out[..BODY].copy_from_slice(&body);
    out[BODY..].copy_from_slice(&crc32(&body).to_le_bytes());
    out
}

/// A whole copy with one byte of its first 20 set to something else, and the checksum
/// made to fit again.
fn changed(whole: [u8; COPY_LEN], at: usize, to: u8) -> [u8; COPY_LEN] {
    let mut body: [u8; BODY] = whole[..BODY].try_into().unwrap();
    body[at] = to;
    summed(body)
}

const KEPT: Stored = Stored { active: 0, floor: 3, trial: None, unproven: false };
const ON_TRIAL: Stored = Stored { active: 1, floor: 0x0A0B_0C0D, trial: Some(Trial { slot: 0, starts_left: 3, offered: 0x1122_3344 }), unproven: true };

fn loaded(read: Read) -> Loaded {
    match read {
        Read::Loaded(held) => held,
        other => panic!("nothing loaded: {other:?}"),
    }
}

#[test]
fn the_checksum_is_the_one_zlib_computes() {
    // each value is what Python's zlib.crc32 gave for these bytes on the build machine
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(&[0]), 0xD202_EF8D);
    assert_eq!(crc32(b"a"), 0xE8B7_BE43);
    assert_eq!(crc32(&core::array::from_fn::<u8, 20, _>(|at| at as u8)), 0x3BDD_FFA4);
    assert_eq!(crc32(&[0xFF; 20]), 0x2CF7_72B0);
    assert_eq!(crc32(b"sensor unit update state"), 0xA7D7_D98A);
}

#[test]
fn a_copy_is_these_bytes() {
    // laid out by hand and summed with Python's zlib.crc32, not with the code under test
    assert_eq!(encode(1, &KEPT).unwrap().to_vec(), hex("01000000020000000300000000000000010000003d303022"));
    assert_eq!(encode(0x0102_0304, &ON_TRIAL).unwrap().to_vec(), hex("04030201020101030d0c0b0a443322110403020103d5546c"));
    assert_eq!(decode(&hex("01000000020000000300000000000000010000003d303022")), Some((1, KEPT)));
    assert_eq!(decode(&hex("04030201020101030d0c0b0a443322110403020103d5546c")), Some((0x0102_0304, ON_TRIAL)));
    // a trial in slot 1 is the third value of byte 6
    let other = Stored { active: 0, floor: 9, trial: Some(Trial { slot: 1, starts_left: 0, offered: 9 }), unproven: true };
    assert_eq!(encode(7, &other).unwrap()[..8], [7, 0, 0, 0, 2, 0, 2, 0]);
    assert_eq!(decode(&encode(7, &other).unwrap()), Some((7, other)));
    // no trial, and the slot that is not kept holds nothing proven: the fourth
    let marked = Stored { unproven: true, ..KEPT };
    assert_eq!(encode(9, &marked).unwrap().to_vec(), hex("0900000002000300030000000000000009000000bbeb3e06"));
    assert_eq!(decode(&hex("0900000002000300030000000000000009000000bbeb3e06")), Some((9, marked)));
    // a trial is never of a proven image, and byte 6 has no fifth value
    assert_eq!(encode(7, &Stored { unproven: false, ..other }), None);
    let mut fifth = encode(9, &marked).unwrap();
    fifth[6] = 4;
    assert_eq!(decode(&fifth), None);
}

#[test]
fn every_state_comes_back_and_no_single_change_to_a_copy_is_whole() {
    let mut rng = Lcg(84);
    for _ in 0..2_000 {
        let (seq, stored) = (rng.seq(), rng.state());
        let whole = encode(seq, &stored).unwrap();
        assert_eq!(decode(&whole), Some((seq, stored)));
        for bit in 0..COPY_LEN * 8 {
            let mut flipped = whole;
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(decode(&flipped), None, "bit {bit} of {whole:02x?}");
        }
        let mut other = whole;
        let at = rng.next(COPY_LEN as u64) as usize;
        other[at] = other[at].wrapping_add(1 + rng.next(255) as u8);
        assert_eq!(decode(&other), None);
    }
    // the first and the last number a write can have
    for seq in [1, u32::MAX - 1] {
        assert_eq!(decode(&encode(seq, &ON_TRIAL).unwrap()), Some((seq, ON_TRIAL)));
    }
}

#[test]
fn what_this_code_would_not_write_is_not_whole_even_with_a_checksum_that_fits() {
    let whole = encode(5, &ON_TRIAL).unwrap();
    assert_eq!(changed(whole, 4, LAYOUT), whole, "the helper gives the copy back when nothing changes");
    assert_eq!(decode(&changed(whole, 4, 1)), None, "the layout before this one");
    assert_eq!(decode(&changed(whole, 4, 3)), None, "another layout");
    assert_eq!(decode(&changed(whole, 4, 0)), None, "no layout");
    assert_eq!(decode(&changed(whole, 5, 2)), None, "a third slot kept");
    assert_eq!(decode(&changed(whole, 5, 0)), None, "the trial in the kept slot");
    assert_eq!(decode(&changed(whole, 6, 3)), None, "a trial in a third slot");
    assert_eq!(decode(&changed(whole, 6, 255)), None, "a trial in a slot far off");
    assert_eq!(decode(&changed(whole, 6, 0)), None, "no trial, and a trial's bytes");
    assert_eq!(decode(&changed(whole, 0, 6)), None, "the number differs at its two ends");
    assert_eq!(decode(&changed(whole, 16, 6)), None, "the number differs at its two ends");
    assert_eq!(decode(&changed(whole, 19, 1)), None, "the number differs at its two ends");
    // with no trial, the trial's bytes are zero
    let kept = encode(5, &KEPT).unwrap();
    assert_eq!(decode(&changed(kept, 7, 1)), None, "starts left with no trial");
    for at in 12..16 {
        assert_eq!(decode(&changed(kept, at, 1)), None, "an offer with no trial");
    }
    // the numbers no write has, in a copy laid out right in every other way
    for seq in [0u32, u32::MAX] {
        let mut body: [u8; BODY] = kept[..BODY].try_into().unwrap();
        body[0..4].copy_from_slice(&seq.to_le_bytes());
        body[16..20].copy_from_slice(&seq.to_le_bytes());
        assert_eq!(decode(&summed(body)), None);
        assert_eq!(encode(seq, &KEPT), None);
    }
    assert_eq!(encode(5, &Stored { active: 2, ..KEPT }), None);
    assert_eq!(encode(5, &Stored { active: 0, ..ON_TRIAL }), None);
    // a store never written: zeros, or erased to ones; and a slice of another length
    assert_eq!(decode(&[0; COPY_LEN]), None);
    assert_eq!(decode(&[0xFF; COPY_LEN]), None);
    assert_eq!(decode(&whole[..COPY_LEN - 1]), None);
    assert_eq!(decode(&[whole.as_slice(), &[0]].concat()), None);
    assert_eq!(decode(&[]), None);
}

#[test]
fn the_newer_of_two_whole_copies_is_loaded_and_two_that_cannot_both_be_ours_are_not() {
    let older = encode(8, &KEPT).unwrap();
    let newer = encode(9, &ON_TRIAL).unwrap();
    let junk = [0xFFu8; COPY_LEN];
    assert_eq!(load([&junk, &junk]), Read::Nothing);
    assert_eq!(load([&[], &[]]), Read::Nothing);
    assert_eq!(load([&older, &junk]), Read::Loaded(Loaded { stored: KEPT, seq: 8, copy: 0, settled: false }));
    assert_eq!(load([&junk, &older]), Read::Loaded(Loaded { stored: KEPT, seq: 8, copy: 1, settled: false }));
    assert_eq!(load([&older, &newer]), Read::Loaded(Loaded { stored: ON_TRIAL, seq: 9, copy: 1, settled: false }));
    assert_eq!(load([&newer, &older]), Read::Loaded(Loaded { stored: ON_TRIAL, seq: 9, copy: 0, settled: false }));
    // the same state in both, under neighbouring numbers
    let again = encode(10, &ON_TRIAL).unwrap();
    assert_eq!(load([&again, &newer]), Read::Loaded(Loaded { stored: ON_TRIAL, seq: 10, copy: 0, settled: true }));
    assert_eq!(load([&newer, &again]), Read::Loaded(Loaded { stored: ON_TRIAL, seq: 10, copy: 1, settled: true }));
    // the same number twice, even with the same state; numbers two apart
    assert_eq!(load([&newer, &newer]), Read::Contradiction);
    assert_eq!(load([&older, &again]), Read::Contradiction);
    assert_eq!(load([&again, &older]), Read::Contradiction);
    // the newer copy has the lower floor, by one
    let fell = encode(9, &Stored { floor: KEPT.floor - 1, ..KEPT }).unwrap();
    assert_eq!(load([&older, &fell]), Read::Contradiction);
    assert_eq!(load([&fell, &older]), Read::Contradiction);
    // the same floor, and a higher one, are what a write leaves
    assert!(loaded(load([&older, &encode(9, &KEPT).unwrap()])).settled);
    assert_eq!(loaded(load([&older, &encode(9, &Stored { floor: KEPT.floor + 1, ..KEPT }).unwrap()])).stored.floor, 4);
}

#[test]
fn the_next_write_goes_to_the_copy_that_does_not_hold_the_newest_state() {
    assert_eq!(next(&Read::Nothing, &KEPT), Ok(Write { copy: 0, bytes: encode(1, &KEPT).unwrap() }));
    let held = |copy, seq| Read::Loaded(Loaded { stored: KEPT, seq, copy, settled: false });
    assert_eq!(next(&held(0, 1), &ON_TRIAL), Ok(Write { copy: 1, bytes: encode(2, &ON_TRIAL).unwrap() }));
    assert_eq!(next(&held(1, 2), &ON_TRIAL), Ok(Write { copy: 0, bytes: encode(3, &ON_TRIAL).unwrap() }));
    // the state the store holds may be written again: that is how it is settled
    assert_eq!(next(&held(1, 2), &KEPT), Ok(Write { copy: 0, bytes: encode(3, &KEPT).unwrap() }));
    // refusals
    assert_eq!(next(&Read::Contradiction, &KEPT), Err(Refusal::Contradiction));
    assert_eq!(next(&Read::Nothing, &Stored { active: 2, ..KEPT }), Err(Refusal::NotReadable));
    assert_eq!(next(&Read::Contradiction, &Stored { active: 2, ..KEPT }), Err(Refusal::NotReadable));
    assert_eq!(next(&held(0, 1), &Stored { floor: KEPT.floor - 1, ..KEPT }), Err(Refusal::FloorWouldFall));
    assert!(next(&held(0, 1), &Stored { floor: KEPT.floor + 1, ..KEPT }).is_ok());
    // a store with nothing in it takes any floor: there is none to fall below
    assert!(next(&Read::Nothing, &Stored { floor: 0, ..KEPT }).is_ok());
    // the last number, and the end
    assert_eq!(next(&held(0, u32::MAX - 2), &KEPT), Ok(Write { copy: 1, bytes: encode(u32::MAX - 1, &KEPT).unwrap() }));
    assert_eq!(next(&held(0, u32::MAX - 1), &KEPT), Err(Refusal::Spent));
    // a reading made up by a caller is refused, not a panic
    assert_eq!(next(&held(0, u32::MAX), &KEPT), Err(Refusal::Spent));
    assert_eq!(next(&held(7, 1), &KEPT).map(|w| w.copy), Ok(0));
}

/// What a copy holds after a write of `new` was cut when `cut` bytes were written, in
/// each of three stores: one that writes over what was there, and two that erase first.
fn cut_copies(old: &[u8; COPY_LEN], new: &[u8; COPY_LEN], cut: usize) -> [[u8; COPY_LEN]; 3] {
    [*old, [0xFF; COPY_LEN], [0; COPY_LEN]].map(|mut under| {
        under[..cut].copy_from_slice(&new[..cut]);
        under
    })
}

#[test]
fn a_write_cut_at_any_byte_leaves_the_state_before_or_the_state_being_written() {
    let mut rng = Lcg(2026);
    let (mut as_before, mut as_written) = (0u32, 0u32);
    for round in 0..3_000 {
        // a store two writes old: the copy about to be written holds the state before
        // the last, or was never written
        let first_seq = 1 + rng.next(1 << if round % 2 == 0 { 9 } else { 31 }) as u32;
        let (oldest, before, written) = (rng.state(), rng.state(), rng.state());
        let before = Stored { floor: before.floor.max(oldest.floor), ..before };
        let written = Stored { floor: written.floor.max(before.floor), ..written };
        let target_old = encode(first_seq, &oldest).unwrap();
        let kept = encode(first_seq + 1, &before).unwrap();
        // the store as it stands: the target is copy 0 or copy 1
        let target = (round % 2) as usize;
        let read = if target == 0 { load([&target_old, &kept]) } else { load([&kept, &target_old]) };
        assert_eq!(loaded(read).stored, before);
        let write = next(&read, &written).unwrap();
        assert_eq!(write.copy as usize, target);
        for cut in 0..=COPY_LEN {
            for (store, torn) in cut_copies(&target_old, &write.bytes, cut).iter().enumerate() {
                // the copy itself: whole only as the old one or the new one, byte for byte
                if decode(torn).is_some() {
                    assert!(*torn == target_old || *torn == write.bytes, "round {round} cut {cut} store {store}: {torn:02x?}");
                }
                let after = if target == 0 { load([torn, &kept]) } else { load([&kept, torn]) };
                let held = loaded(after);
                assert!(held.stored == before || held.stored == written, "round {round} cut {cut} store {store}");
                if cut == COPY_LEN {
                    assert_eq!((held.stored, held.seq, held.copy as usize), (written, first_seq + 2, target));
                } else if held.seq == first_seq + 1 {
                    assert_eq!((held.stored, held.copy as usize), (before, 1 - target));
                    as_before += 1;
                } else {
                    // whole before its last byte was written: the bytes that were left
                    // already stood there
                    assert_eq!((*torn, held.seq), (write.bytes, first_seq + 2));
                    as_written += 1;
                }
            }
        }
    }
    // nearly every cut leaves the state before; a few leave the new one early
    assert!(as_before > 200_000 && as_written > 0, "{as_before} {as_written}");
}

#[test]
fn the_first_write_to_an_empty_store_cut_anywhere_leaves_nothing_or_the_state() {
    let mut rng = Lcg(7);
    for _ in 0..500 {
        let stored = rng.state();
        let write = next(&Read::Nothing, &stored).unwrap();
        for erased in [0xFFu8, 0] {
            let empty = [erased; COPY_LEN];
            assert_eq!(load([&empty, &empty]), Read::Nothing);
            for cut in 0..=COPY_LEN {
                let mut torn = empty;
                torn[..cut].copy_from_slice(&write.bytes[..cut]);
                match load([&torn, &empty]) {
                    Read::Nothing => assert!(cut < COPY_LEN),
                    Read::Loaded(held) => assert_eq!((held.stored, held.seq, held.copy, held.settled, torn), (stored, 1, 0, false, write.bytes)),
                    Read::Contradiction => panic!("one copy cannot contradict"),
                }
            }
        }
    }
}

#[test]
fn bytes_that_are_not_a_copy_are_not_taken_for_one() {
    let mut rng = Lcg(99);
    // made-up bytes, and made-up bytes laid out right in all but the checksum
    for _ in 0..200_000 {
        let junk: [u8; COPY_LEN] = core::array::from_fn(|_| rng.next(256) as u8);
        assert_eq!(decode(&junk), None);
        let mut near = encode(rng.seq(), &rng.state()).unwrap();
        near[BODY..].copy_from_slice(&(rng.next(1 << 32) as u32).to_le_bytes());
        // one made-up checksum in 2³² fits; none of these does
        assert_eq!(decode(&near), None);
    }
    // a cut over an earlier cut: the second write's first bytes, the first write's
    // middle, the old copy's end
    for _ in 0..20_000 {
        let seq = rng.seq().min(u32::MAX - 3);
        let old = encode(seq, &rng.state()).unwrap();
        let (first, second) = (encode(seq + 2, &rng.state()).unwrap(), encode(seq + 2, &rng.state()).unwrap());
        let (a, b) = (rng.next(COPY_LEN as u64 + 1) as usize, rng.next(COPY_LEN as u64 + 1) as usize);
        let mut torn = old;
        torn[..a.max(b)].copy_from_slice(&first[..a.max(b)]);
        torn[..a.min(b)].copy_from_slice(&second[..a.min(b)]);
        if decode(&torn).is_some() {
            assert!(torn == old || torn == first || torn == second);
        }
    }
}
