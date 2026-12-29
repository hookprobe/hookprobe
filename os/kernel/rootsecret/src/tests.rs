// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use super::*;
use std::collections::HashSet;

type Block = [u8; BLOCK];
const A: [u8; SECRET] = *b"the first secret of this machine";
const B: [u8; SECRET] = *b"another one, for other questions";
/// Python: `zlib.crc32(b"HEQKROOT" + bytes([1, 0, 0, 0]) + b"the first secret of this machine")`
const SUM_OF_A: u32 = 0x51f2_9499;

fn good(secret: &[u8; SECRET]) -> Block {
    let mut b = [0; BLOCK];
    fill(&mut b, secret);
    b
}

/// What stands on the disk, and what it does wrong.
struct Fake {
    on: [Block; 2],
    /// Written and not yet flushed: a power cut may keep any part of it.
    late: Option<(usize, Block)>,
    unreadable: [bool; 2],
    no_writes: bool,
    no_flush: bool,
    /// Says yes to a write and keeps this instead.
    keeps: Option<Block>,
    /// Steps until the power goes.
    power: usize,
    log: String,
}

impl Fake {
    fn new(on: [Block; 2]) -> Self {
        Fake { on, late: None, unreadable: [false; 2], no_writes: false, no_flush: false, keeps: None, power: usize::MAX, log: String::new() }
    }

    fn step(&mut self, what: &str, at: u64) -> Option<usize> {
        let i = PLACES.iter().position(|p| *p == at).expect("one of the two places");
        self.power = self.power.checked_sub(1)?;
        self.log += what;
        self.log += if what == "f" { " " } else { ["1", "2"][i] };
        Some(i)
    }
}

impl Disk for Fake {
    fn read(&mut self, at: u64, block: &mut Block) -> bool {
        let Some(i) = self.step("r", at) else { return false };
        *block = match self.late {
            Some((j, b)) if i == j => b,
            _ => self.on[i],
        };
        !self.unreadable[i]
    }

    fn write(&mut self, at: u64, block: &Block) -> bool {
        let Some(i) = self.step("w", at) else { return false };
        if self.no_writes {
            return false;
        }
        assert!(self.late.is_none(), "a second write before the first one was flushed");
        self.late = Some((i, self.keeps.unwrap_or(*block)));
        true
    }

    fn flush(&mut self) -> bool {
        if self.step("f", 0).is_none() || self.no_flush {
            return false;
        }
        if let Some((i, b)) = self.late.take() {
            self.on[i] = b;
        }
        true
    }
}

type Started = Result<([u8; SECRET], How), Stop>;

/// One start of the machine. Checks what holds for every start.
fn start(disk: &mut Fake, new: &[u8; SECRET]) -> Started {
    let (mut block, mut secret, mut asked) = ([7; BLOCK], [7; SECRET], false);
    let random = |s: &mut [u8; SECRET]| {
        *s = *new;
        asked = true;
        true
    };
    let done = open(disk, random, &mut block, &mut secret);
    assert_eq!(block, [0; BLOCK], "the room to work in is wiped");
    match done {
        Err(_) => assert_eq!(secret, [0; SECRET], "no secret comes with a stop"),
        Ok(How::Drawn) => assert!(asked && secret == *new),
        Ok(_) => assert!(!asked, "random numbers are for a new secret only"),
    }
    done.map(|how| (secret, how))
}

#[test]
fn the_bytes_on_the_disk_are_these() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926); // the check value that every description of CRC-32 gives
    let b = good(&A);
    assert_eq!(b[..8], *b"HEQKROOT");
    assert_eq!(b[8..12], [1, 0, 0, 0]);
    assert_eq!(b[12..44], A);
    assert_eq!(b[44..48], SUM_OF_A.to_le_bytes());
    assert_eq!(b[48..], [0; BLOCK - 48]);
    assert_eq!(PLACES, [0, 4096]);
}

#[test]
fn the_first_start_draws_and_every_later_one_finds_the_same() {
    let mut d = Fake::new([[0; BLOCK]; 2]);
    assert_eq!(start(&mut d, &A), Ok((A, How::Drawn)));
    assert_eq!(d.log, "r1r2w1f r1w2f r2"); // the second only after the first stands there
    d.log.clear();
    assert_eq!(start(&mut d, &B), Ok((A, How::Found)));
    assert_eq!(d.log, "r1r2");
}

/// Every pair of what the two places can hold, on a disk that takes writes and on two that do not.
#[test]
fn every_pair_of_copies_has_its_answer() {
    let mut bad = good(&A);
    bad[20] ^= 1;
    let mut newer = good(&A);
    newer[8] = 2;
    let sum = crc32(&newer[..44]);
    newer[44..48].copy_from_slice(&sum.to_le_bytes());
    let kinds = [("good", good(&A)), ("other", good(&B)), ("empty", [0; BLOCK]), ("bad", bad), ("newer", newer), ("unreadable", good(&A))];
    let new = *b"0123456789abcdef0123456789abcdef";
    for (one, first) in &kinds {
        for (two, second) in &kinds {
            let is = (*one, *two);
            let has = |k: &str| is.0 == k || is.1 == k;
            let kept = if has("good") { A } else { B };
            let (works, fails): (Started, Started) = if has("newer") {
                (Err(Stop::Newer), Err(Stop::Newer))
            } else if is == ("good", "good") || is == ("other", "other") {
                (Ok((kept, How::Found)), Ok((kept, How::Found)))
            } else if has("good") && has("other") {
                (Err(Stop::Different), Err(Stop::Different))
            } else if is == ("good", "empty") || is == ("other", "empty") {
                (Ok((kept, How::Repaired)), Err(Stop::NotWritten))
            } else if has("good") || has("other") {
                (Ok((kept, How::Repaired)), Ok((kept, How::OneCopy)))
            } else if is == ("empty", "empty") || is == ("bad", "empty") {
                (Ok((new, How::Drawn)), Err(Stop::NotWritten))
            } else if has("unreadable") {
                (Err(Stop::Unreadable), Err(Stop::Unreadable))
            } else {
                (Err(Stop::Damaged), Err(Stop::Damaged))
            };
            let fresh = || {
                let mut d = Fake::new([*first, *second]);
                d.unreadable = [is.0 == "unreadable", is.1 == "unreadable"];
                d
            };
            let mut d = fresh();
            let got = start(&mut d, &new);
            if has("unreadable") {
                assert_eq!(got, fails, "{is:?}: what does not read does not read back either");
            } else {
                assert_eq!(got, works, "{is:?}");
                if let Ok((secret, how)) = got {
                    assert_eq!(d.on, [good(&secret); 2], "{is:?}: both copies are good afterwards");
                    assert_eq!(d.log.contains('w'), how != How::Found, "{is:?}");
                }
            }
            if got.is_err() {
                assert!(!d.log.contains('w'), "{is:?}: a stop changes nothing");
            }
            for (no_writes, no_flush) in [(true, false), (false, true)] {
                let mut d = fresh();
                (d.no_writes, d.no_flush) = (no_writes, no_flush);
                assert_eq!(start(&mut d, &new), fails, "{is:?} on a disk that takes nothing");
            }
        }
    }
}

/// A disk that puts a good block in the place of a broken one when it is written.
struct Healing(Fake);

impl Disk for Healing {
    fn read(&mut self, at: u64, block: &mut Block) -> bool {
        self.0.read(at, block)
    }

    fn write(&mut self, at: u64, block: &Block) -> bool {
        self.0.unreadable = [false; 2];
        self.0.write(at, block)
    }

    fn flush(&mut self) -> bool {
        self.0.flush()
    }
}

#[test]
fn a_place_that_reads_again_after_the_write_is_repaired() {
    for i in 0..2 {
        let mut d = Healing(Fake::new([good(&A); 2]));
        d.0.unreadable[i] = true;
        let mut secret = [0; SECRET];
        assert_eq!(open(&mut d, |_| false, &mut [0; BLOCK], &mut secret), Ok(How::Repaired));
        assert_eq!(secret, A);
    }
}

#[test]
fn a_disk_that_keeps_something_else_is_noticed() {
    let cases: [([Block; 2], Started); 3] =
        [([[0; BLOCK]; 2], Err(Stop::NotWritten)), ([good(&A), [1; BLOCK]], Ok((A, How::OneCopy))), ([[1; BLOCK], good(&A)], Ok((A, How::OneCopy)))];
    for (on, want) in cases {
        for keeps in [good(&B), [0; BLOCK], [9; BLOCK]] {
            let mut d = Fake::new(on);
            d.keeps = Some(keeps);
            assert_eq!(start(&mut d, &A), want);
        }
    }
}

#[test]
fn one_wrong_bit_anywhere_is_a_damaged_copy() {
    for at in 0..BLOCK {
        let bits = if at < END { 8 } else { 1 };
        for bit in 0..bits {
            let mut b = good(&A);
            b[at] ^= 1 << bit;
            assert!(judge(&b) == State::Bad, "byte {at}, bit {bit}");
        }
    }
    let mut last = [0; BLOCK];
    last[BLOCK - 1] = 1;
    assert_eq!(start(&mut Fake::new([last; 2]), &A), Err(Stop::Damaged));
}

#[test]
fn without_random_numbers_there_is_no_secret() {
    let sources: [fn(&mut [u8; SECRET]) -> bool; 4] = [
        |_| false,
        |s| {
            *s = A;
            false
        },
        |_| true, // says yes and gives nothing
        |s| {
            s.fill(0xff);
            true
        },
    ];
    for source in sources {
        let (mut d, mut secret) = (Fake::new([[0; BLOCK]; 2]), B);
        assert_eq!(open(&mut d, source, &mut [0; BLOCK], &mut secret), Err(Stop::NoRandom));
        assert_eq!(secret, [0; SECRET]);
        assert_eq!(d.log, "r1r2");
    }
}

/// What may be left of a block when the power goes while it is written: any of its sectors, or its first or last bytes.
fn torn(old: &Block, new: &Block) -> HashSet<Block> {
    let mix = |takes: &dyn Fn(usize) -> bool| -> Block { core::array::from_fn(|i| if takes(i) { new[i] } else { old[i] }) };
    let differ: Vec<usize> = (0..BLOCK / 512).filter(|s| old[s * 512..][..512] != new[s * 512..][..512]).collect();
    let mut out = HashSet::new();
    for mask in 0..1u32 << differ.len() {
        out.insert(mix(&|i| differ.iter().position(|s| *s == i / 512).is_some_and(|k| (mask >> k) & 1 == 1)));
    }
    for n in [1, 7, 8, 9, 12, 13, 28, 43, 44, 45, 47, 48] {
        out.insert(mix(&|i| i < n));
        out.insert(mix(&|i| i >= n));
    }
    out
}

/// The disk, and the secret if one was ever handed out.
type Machine = ([Block; 2], Option<[u8; SECRET]>);

/// Three starts in a row, each cut at every step and in every way, from every state that this can lead to. A secret that was
/// handed out once is the secret of every later start, and a start with power always gives one.
#[test]
fn no_power_cut_changes_or_loses_a_secret_that_was_used() {
    let mut rest = [0; BLOCK];
    rest[600] = 5; // the first copy is damaged and the second empty: nothing was ever used
    let mut now: HashSet<Machine> = HashSet::from([([[0; BLOCK]; 2], None), ([rest, [0; BLOCK]], None)]);
    let (mut starts, mut cuts) = (0, 0);
    for round in 1..=3u8 {
        let new: [u8; SECRET] = core::array::from_fn(|i| (i as u8) ^ (round << 5));
        let mut next: HashSet<Machine> = HashSet::new();
        for (on, before) in &now {
            for power in 0.. {
                let mut d = Fake::new(*on);
                d.power = power;
                let got = start(&mut d, &new);
                let mut used = *before;
                if let Ok((secret, _)) = got {
                    assert!(used.is_none_or(|u| u == secret), "another secret than the one that was used");
                    used = Some(secret);
                }
                if d.power > 0 {
                    let (secret, _) = got.expect("a start with power gives a secret");
                    assert_eq!(d.on, [good(&secret); 2]);
                    starts += 1;
                    break;
                }
                let left: Vec<[Block; 2]> = match d.late {
                    Some((0, b)) => torn(&d.on[0], &b).into_iter().map(|t| [t, d.on[1]]).collect(),
                    Some((_, b)) => torn(&d.on[1], &b).into_iter().map(|t| [d.on[0], t]).collect(),
                    None => vec![d.on],
                };
                cuts += left.len();
                if round < 3 {
                    next.extend(left.into_iter().map(|on| (on, used)));
                }
            }
        }
        now = next;
    }
    assert!(starts > 200 && cuts > 5_000, "too little was tried: {starts} starts, {cuts} cuts");
}
