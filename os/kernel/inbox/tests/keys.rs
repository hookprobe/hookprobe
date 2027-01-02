// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg(feature = "keys")]

use inbox::{keys::*, *};

const ROOT: [u8; 32] = [7; 32];

mod disk;
use disk::{Disk, Lands, LANDS};

fn empty() -> Disk {
    Disk::new(KEY_BLOCKS, 8)
}

/// Stands for the slow stretching of an owner key.
fn stretch(key: &str, lock: Lock) -> [u8; 32] {
    let mut out = [lock.salt[0]; 32];
    key.bytes().zip(&mut out).for_each(|(b, o)| *o ^= b);
    out
}
fn lock(n: u8) -> Lock {
    Lock { salt: [n; 16], rounds: 600_000 }
}
fn keeper(disk: Disk) -> Keeper<Disk> {
    Keeper::new(disk, ROOT).unwrap()
}
fn open(k: &mut Keeper<Disk>, key: &str) -> Option<Opened> {
    k.locks().into_iter().find_map(|l| k.open(&stretch(key, l), l))
}
fn message() -> Message {
    let Said::Message(m) = Said::read(b"name=Ada&email=ada@garden.example&subject=demo&message=About+the+garden") else { panic!() };
    m
}
fn seal(k: &mut Keeper<Disk>, id: u64) -> Option<Vec<u8>> {
    k.closing(|r| { r.fill(id as u8); true })?.seal(id, &message().write())
}
/// The disk of a keeper, by a shared one.
#[derive(Clone)]
struct Shared(std::rc::Rc<std::cell::RefCell<Disk>>);
impl Store for Shared {
    fn blocks(&self) -> u32 {
        self.0.borrow().blocks()
    }
    fn read(&mut self, block: u32, out: &mut [u8]) -> bool {
        self.0.borrow_mut().read(block, out)
    }
    fn write(&mut self, block: u32, data: &[u8]) -> bool {
        self.0.borrow_mut().write(block, data)
    }
    fn flush(&mut self) -> bool {
        self.0.borrow_mut().flush()
    }
}
/// Does `job`, and gives back the disk.
fn with<T>(disk: Disk, job: impl FnOnce(&mut Keeper<Shared>) -> T) -> (Disk, T) {
    let shared = Shared(std::rc::Rc::new(std::cell::RefCell::new(disk)));
    let out = job(&mut Keeper::new(shared.clone(), ROOT).unwrap());
    let disk = shared.0.borrow().clone();
    (disk, out)
}
fn cuts() -> impl Iterator<Item = (usize, Lands)> {
    (1..=4).flat_map(|cut| LANDS.map(|l| (cut, l)))
}
fn made() -> Disk {
    let (disk, ok) = with(empty(), |k| k.begin(&stretch("old key", lock(1)), lock(1), [3; 32], 0).is_some());
    assert!(ok);
    disk
}

#[test]
fn only_the_owner_key_opens_a_message() {
    let mut k = keeper(empty());
    assert_eq!((k.state(), k.locks().len(), seal(&mut k, 1)), (State::None, 0, None));
    let mut k = keeper(made());
    assert_eq!((k.state(), k.locks()), (State::Ready, vec![lock(1)]));
    let sealed = seal(&mut k, 5).unwrap();
    assert_eq!(sealed.len(), message().write().len() + SEALING);
    assert!(open(&mut k, "a guess").is_none() && k.open(&stretch("old key", lock(2)), lock(2)).is_none());
    let opened = open(&mut k, "old key").unwrap();
    assert_eq!(opened.message(5, &sealed), Some(message()));
    assert_eq!(opened.message(6, &sealed), None, "it is bound to its number");
    for at in (0..sealed.len()).step_by(7) {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert_eq!(opened.message(5, &bad), None, "{at}");
    }
    assert!([0, 1, 1119, 1120, 1135].into_iter().all(|n| opened.message(5, &sealed[..n]).is_none()));
    assert!(k.closing(|_| false).unwrap().seal(1, b"x").is_none(), "without random numbers nothing is closed");
}

#[test]
fn another_machine_or_a_changed_disk() {
    let good = made();
    let mut other = Keeper::new(good.clone(), [8; 32]).unwrap();
    assert_eq!((other.state(), other.locks().len()), (State::Damaged, 0), "the disk alone, without the root secret, is nothing");
    assert!(other.closing(|_| true).is_none() && other.open(&stretch("old key", lock(1)), lock(1)).is_none());
    // Each byte that is used, in both copies: nothing is taken any more
    for at in (0..1328).step_by(5) {
        let mut bad = good.clone();
        for copy in [0, 16] {
            bad.data[copy + at / BLOCK][at % BLOCK] ^= 0x10;
        }
        let mut k = keeper(bad);
        assert_eq!(k.state(), State::Damaged, "{at}");
        assert!(k.closing(|_| true).is_none() && open(&mut k, "old key").is_none());
    }
    // In one copy only: the other one is used, and the next opening repairs it
    for copy in [0, 16] {
        let mut bad = good.clone();
        bad.data[copy + 1][9] ^= 1;
        let (disk, ok) = with(bad, |k| {
            let opened = k.open(&stretch("old key", lock(1)), lock(1)).unwrap();
            k.settle(&opened)
        });
        assert!(ok && disk.data == good.data);
    }
    let mut k = keeper(Disk { unreadable: true, ..good });
    assert_eq!(k.state(), State::Unread);
    assert!(k.begin(&[0; 32], lock(1), [1; 32], 0).is_none(), "nothing is written over what could not be read");
    assert!(Keeper::new(Disk { data: vec![[0; BLOCK]; 31], ..empty() }, ROOT).is_none());
}

/// What the caller's record of the owner key says: the old one until `change` is through, the new one after it.
fn rotate(disk: Disk) -> (Disk, &'static str) {
    with(disk, |k| {
        let old = k.open(&stretch("old key", lock(1)), lock(1)).unwrap();
        let Some(new) = k.change(&old, &stretch("new key", lock(2)), lock(2)) else { return "old key" };
        k.settle(&new);
        "new key"
    })
}

#[test]
fn the_power_goes_at_every_step_of_a_change() {
    let (done, owner) = rotate(made().again());
    assert_eq!((owner, done.steps), ("new key", 4));
    let mut k = keeper(done.clone());
    assert_eq!(k.locks(), [lock(2)]);
    assert!(open(&mut k, "old key").is_none(), "nothing of the old key is left");
    assert_eq!(done.data[..16], done.data[16..]);
    let sealed = seal(&mut keeper(made()), 5).unwrap();
    // Between the new copy and the caller's record: it says the old key, or the new one if the power went right after it was written
    let (between, _) = with(made().again(), |k| {
        let old = k.open(&stretch("old key", lock(1)), lock(1)).unwrap();
        assert!(k.change(&old, &stretch("new key", lock(2)), lock(2)).is_some());
        assert_eq!(k.locks(), [lock(1), lock(2)]);
    });
    let cut_off = cuts().map(|(cut, lands)| {
        let (disk, owner) = rotate(Disk { cut, lands, ..made().again() });
        assert_eq!(owner, if cut <= 2 { "old key" } else { "new key" });
        (cut, disk, owner)
    });
    for (cut, disk, owner) in cut_off.chain([(0, between.clone(), "old key"), (0, between, "new key")]) {
        let mut k = keeper(disk.again());
        assert_eq!(k.state(), State::Ready, "{cut}");
        let opened = open(&mut k, owner).unwrap_or_else(|| panic!("cut {cut}: {owner}"));
        assert_eq!(opened.message(5, &sealed), Some(message()));
        assert!(k.settle(&opened));
        assert_eq!(k.locks().len(), 1);
        assert!(open(&mut k, if owner == "old key" { "new key" } else { "old key" }).is_none());
        // and the next change goes through as well
        let opened = open(&mut k, owner).unwrap();
        let third = k.change(&opened, &stretch("third", lock(3)), lock(3)).unwrap();
        assert!(k.settle(&third) && k.locks() == [lock(3)]);
        assert_eq!(third.message(5, &sealed), Some(message()));
    }
}

#[test]
fn the_power_goes_while_the_pair_is_made() {
    for (cut, lands) in cuts() {
        let (disk, ok) = with(Disk { cut, lands, ..empty() }, |k| k.begin(&stretch("old key", lock(1)), lock(1), [3; 32], 0).is_some());
        assert!(!ok);
        let mut k = keeper(disk.again());
        assert_eq!(k.state(), if cut <= 2 { State::None } else { State::Ready }, "{cut}");
        // a start without the owner: the copy that is there is there twice, and one of them may break now
        assert!(k.mend());
        let opened = if cut <= 2 { k.begin(&stretch("old key", lock(3)), lock(3), [3; 32], 0) } else { open(&mut k, "old key") };
        assert!(k.settle(&opened.unwrap()));
    }
}

#[test]
fn one_good_copy_is_written_over_the_other() {
    let good = made();
    for copy in [0, 16] {
        for spoil in [|_: u8| 0u8, |b: u8| b ^ 1] {
            let mut bad = good.clone();
            bad.data[copy..copy + 4].iter_mut().flatten().for_each(|b| *b = spoil(*b));
            let (mended, ok) = with(bad.clone(), |k| k.mend());
            assert!(ok && mended.data == good.data);
            // the power goes: the good one is never touched
            for lands in LANDS {
                let (disk, ok) = with(Disk { cut: 1, lands, ..bad.clone().again() }, |k| k.mend());
                assert!(!ok && keeper(disk.again()).state() == State::Ready);
            }
        }
    }
    let between = with(made().again(), |k| {
        let old = k.open(&stretch("old key", lock(1)), lock(1)).unwrap();
        assert!(k.change(&old, &stretch("new key", lock(2)), lock(2)).is_some());
    }).0;
    let (disk, ok) = with(between.clone().again(), |k| k.mend());
    assert!(ok && disk.data == between.data && disk.steps == 0, "two good copies stay as they are");
    let (disk, ok) = with(empty(), |k| k.mend());
    assert!(ok && disk.steps == 0);
}

#[test]
fn a_salt_is_used_once() {
    let mut k = keeper(made());
    let old = open(&mut k, "old key").unwrap();
    assert!(k.change(&old, &stretch("new key", lock(1)), lock(1)).is_none() && k.begin(&stretch("new key", lock(1)), lock(1), [4; 32], 0).is_none());
    assert!(k.change(&old, &stretch("new key", lock(2)), lock(2)).is_some());
    // also of a copy that is damaged
    let mut bad = made();
    bad.data[1][9] ^= 1;
    bad.data[17][9] ^= 1;
    let mut k = keeper(bad);
    assert!(k.state() == State::Damaged && k.begin(&stretch("new key", lock(1)), lock(1), [4; 32], 0).is_none());
    assert!(k.begin(&stretch("new key", lock(2)), lock(2), [4; 32], 0).is_some());
}

#[test]
fn erased() {
    for (cut, lands) in cuts() {
        let (disk, ok) = with(Disk { cut, lands, ..made().again() }, |k| k.erase());
        assert!(!ok);
        let mut k = keeper(disk.again());
        assert!(k.erase() && k.state() == State::None && k.closing(|_| true).is_none());
    }
}

#[test]
fn a_new_pair_after_the_owner_key_was_lost() {
    let sealed = seal(&mut keeper(made()), 5).unwrap();
    for (cut, lands) in cuts().chain([(usize::MAX, Lands::All)]) {
        let (disk, ok) = with(Disk { cut, lands, ..made().again() }, |k| k.begin(&stretch("new key", lock(2)), lock(2), [4; 32], 0).is_some());
        assert_eq!(ok, cut == usize::MAX);
        let mut k = keeper(disk.again());
        let (owner, wrong) = if cut <= 2 { ("old key", "new key") } else { ("new key", "old key") };
        assert!(open(&mut k, wrong).is_none());
        assert_eq!(k.generation(), Some(if cut <= 2 { 1 } else { 2 }), "the new pair counts as soon as one copy of it is whole, also if `begin` said no");
        let opened = open(&mut k, owner).unwrap();
        assert_eq!(opened.message(5, &sealed).is_some(), cut <= 2, "the old messages stay closed for the new pair");
        assert!(k.settle(&opened));
        let new = seal(&mut k, 6).unwrap();
        assert_eq!(opened.message(6, &new), Some(message()), "what comes in is closed for the pair that the owner opens");
    }
}

#[test]
fn a_new_pair_comes_after_every_message_that_is_there() {
    let mut bad = made();
    for at in [0, 16] {
        bad.data[at][9] ^= 1; // both copies: nothing says any more which pair it was
    }
    let mut k = keeper(bad);
    assert_eq!((k.state(), k.generation()), (State::Damaged, None));
    assert!(k.begin(&stretch("new key", lock(2)), lock(2), [4; 32], 7).is_some());
    assert_eq!((k.generation(), k.closing(|_| true).unwrap().generation()), (Some(8), 8));
}
