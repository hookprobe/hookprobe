// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The store of installed programs: every write may be the last one before the power goes.
extern crate std;
use super::*;
use std::collections::BTreeMap;
use std::vec::Vec;

const AT: u64 = 7;
const MOST: Rights = Rights { io_pages: 16, front_kib: 1024, web_kib: 1024, store_kib: 16 * 1024, timer_s: 10, memory_kib: 2048, line: 1, pages: 1, service_kib: 1024 };
const SMALL: Rights = Rights { io_pages: 2, front_kib: 100, ..Rights::NONE };
const LARGE: Rights = Rights { io_pages: 2, front_kib: 200, ..Rights::NONE };

/// A disk whose power goes after `left` writes. The write it goes in leaves a sector of neither content.
#[derive(Clone, Default)]
struct Disk {
    s: BTreeMap<u64, [u8; 512]>,
    left: Option<usize>,
    writes: usize,
    deaf: bool,
    /// Every write, and `None` for a flush.
    log: Vec<Option<(u64, [u8; 512])>>,
}
impl Disk {
    /// What a disk with a write cache can have kept when the power goes at any moment after `first`: everything before the last
    /// flush, and any part of what came after it.
    fn after_a_cut(&self, first: &Disk) -> Vec<Disk> {
        let mut all = Vec::new();
        for end in 0..=self.log.len() {
            let safe = self.log[..end].iter().rposition(|e| e.is_none()).map_or(0, |k| k + 1);
            let open = end - safe;
            for pick in 0..5 {
                let mut d = Disk { s: first.s.clone(), ..Disk::default() };
                for (k, e) in self.log[..end].iter().enumerate() {
                    let n = k.wrapping_sub(safe);
                    let kept = k < safe || [false, n + 1 == open, n + 1 != open, n % 2 == 0, n % 2 == 1][pick];
                    if let (Some((l, b)), true) = (e, kept) {
                        d.s.insert(*l, *b);
                    }
                }
                all.push(d);
            }
        }
        all
    }
}
impl BlockDev for Disk {
    fn block_count(&self) -> u64 {
        AT + SECTORS
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        assert!((AT..AT + SECTORS).contains(&lba));
        if self.deaf {
            return Err(BlockErr::WriteRefused);
        }
        *buf = self.s.get(&lba).copied().unwrap_or([0; 512]);
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        assert!((AT..AT + SECTORS).contains(&lba));
        if self.left == Some(0) {
            return Err(BlockErr::WriteRefused);
        }
        let mut b = *buf;
        if let Some(n) = &mut self.left {
            *n -= 1;
            if *n == 0 {
                b[200..].fill(0xEE);
            }
        }
        self.s.insert(lba, b);
        self.writes += 1;
        self.log.push(Some((lba, b)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        self.log.push(None);
        Ok(())
    }
}

fn name(n: &str) -> [u8; 16] {
    let mut x = [0; 16];
    x[..n.len()].copy_from_slice(n.as_bytes());
    x
}
fn package(n: &str, svn: u64, r: &Rights) -> Vec<u8> {
    let elf: Vec<u8> = (0..1500).map(|i| (i as u64 * 7 + svn) as u8).collect();
    let m = wl::Manifest { kind: wl::KIND_EL0, name: name(n), version: 1, svn, target: wl::TARGET_QEMU_VIRT, abi: 1, window_lo: 0x1_4000_0000, window_hi: 0x1_4040_0000, mem_max: 0x10_0000, budget_us: 20_000 };
    let mut p = crate::apps::header(&m, r, elf.len()).unwrap().to_vec();
    p.extend(elf);
    p.extend([0xE5; wl::SIGS_LEN]);
    p
}
/// The number of the version that runs.
fn runs(d: &Disk, n: &str) -> Option<u64> {
    let mut b = std::vec![0; wl::MAX_PACKAGE];
    load(d, AT, &name(n), &mut b).ok().map(|p| crate::apps::read(p, &MOST).unwrap().package.manifest.svn)
}
fn waiting(d: &Disk, n: &str) -> Option<[u8; 32]> {
    let t = table(d, AT).unwrap();
    let e = t.programs[t.place(&name(n))?];
    (e.waits != 0).then(|| *e.hash(e.waits))
}
fn bring(d: &mut Disk, n: &str, svn: u64, r: &Rights) -> Result<Put, Refusal> {
    put(d, AT, &package(n, svn, r), &MOST)
}
fn agree(d: &mut Disk, n: &str) {
    let h = waiting(d, n).unwrap();
    accept(d, AT, &name(n), &h).unwrap();
}
fn with(n: &str, svn: u64, r: &Rights) -> Disk {
    let mut d = Disk::default();
    assert_eq!(bring(&mut d, n, svn, r), Ok(Put::Waits));
    agree(&mut d, n);
    d
}

#[test]
fn nothing_runs_before_the_owner_agrees() {
    let mut d = Disk::default();
    assert_eq!(bring(&mut d, "pages", 3, &SMALL), Ok(Put::Waits));
    assert_eq!(runs(&d, "pages"), None);
    assert_eq!(accept(&mut d, AT, &name("pages"), &[9; 32]), Err(Refusal::Unknown), "not what the owner saw");
    assert_eq!(accept(&mut d, AT, &name("other"), &[9; 32]), Err(Refusal::Unknown));
    agree(&mut d, "pages");
    assert_eq!((runs(&d, "pages"), waiting(&d, "pages")), (Some(3), None));
}

#[test]
fn an_update_with_the_same_rights_runs_and_one_with_more_waits() {
    let mut d = with("pages", 3, &SMALL);
    assert_eq!(bring(&mut d, "pages", 4, &SMALL), Ok(Put::Runs));
    assert_eq!(runs(&d, "pages"), Some(4));
    assert_eq!(bring(&mut d, "pages", 5, &LARGE), Ok(Put::Waits));
    assert_eq!(runs(&d, "pages"), Some(4), "the old version goes on");
    // one that needs no yes takes the place of the one that waits
    assert_eq!(bring(&mut d, "pages", 6, &SMALL), Ok(Put::Runs));
    assert_eq!((runs(&d, "pages"), waiting(&d, "pages")), (Some(6), None));
    assert_eq!(bring(&mut d, "pages", 7, &LARGE), Ok(Put::Waits));
    agree(&mut d, "pages");
    assert_eq!(runs(&d, "pages"), Some(7));
}

/// Faults stop one version, the owner stops the program.
#[test]
fn an_update_starts_what_failed_and_not_what_the_owner_switched_off() {
    let n = name("pages");
    let mut d = with("pages", 1, &SMALL);
    assert_eq!(failed(&mut d, AT, &n), Ok(false));
    assert_eq!((runs(&d, "pages"), bring(&mut d, "pages", 2, &SMALL), runs(&d, "pages")), (None, Ok(Put::Runs), Some(2)));

    switch(&mut d, AT, &n, true).unwrap();
    assert_eq!((bring(&mut d, "pages", 3, &SMALL), runs(&d, "pages")), (Ok(Put::Runs), None));
    switch(&mut d, AT, &n, false).unwrap();
    assert_eq!(runs(&d, "pages"), Some(3));

    // it had failed already when the owner switched it off
    let mut d = with("pages", 1, &SMALL);
    assert_eq!(failed(&mut d, AT, &n), Ok(false));
    switch(&mut d, AT, &n, true).unwrap();
    assert_eq!((bring(&mut d, "pages", 2, &SMALL), runs(&d, "pages")), (Ok(Put::Runs), None));
    // a yes to more rights is a yes to the program
    assert_eq!(bring(&mut d, "pages", 4, &LARGE), Ok(Put::Waits));
    agree(&mut d, "pages");
    assert_eq!(runs(&d, "pages"), Some(4));
}

#[test]
fn the_same_package_again_writes_nothing() {
    let mut d = with("pages", 3, &SMALL);
    let n = d.writes;
    assert_eq!(bring(&mut d, "pages", 3, &SMALL), Ok(Put::Runs));
    bring(&mut d, "pages", 4, &LARGE).unwrap();
    let m = d.writes;
    assert_eq!(bring(&mut d, "pages", 4, &LARGE), Ok(Put::Waits));
    assert_eq!((n < m, d.writes), (true, m));
}

#[test]
fn only_a_version_that_worked_closes_the_way_back() {
    let mut d = with("pages", 3, &SMALL);
    worked(&mut d, AT, &name("pages")).unwrap();
    let n = d.writes;
    worked(&mut d, AT, &name("pages")).unwrap();
    assert_eq!(d.writes, n, "nothing new, nothing written");
    bring(&mut d, "pages", 5, &SMALL).unwrap();
    assert_eq!(bring(&mut d.clone(), "pages", 4, &SMALL), Ok(Put::Runs));
    // the new one never works: the old one is back, and then there is no second way back
    let mut bad = d.clone();
    assert_eq!(failed(&mut bad, AT, &name("pages")), Ok(true));
    assert_eq!(runs(&bad, "pages"), Some(3));
    assert_eq!(failed(&mut bad, AT, &name("pages")), Ok(false));
    assert_eq!(runs(&bad, "pages"), None, "off");
    // it works: nothing older any more, by an update or by faults
    worked(&mut d, AT, &name("pages")).unwrap();
    assert_eq!(bring(&mut d, "pages", 4, &SMALL), Err(Refusal::Old));
    assert_eq!(failed(&mut d, AT, &name("pages")), Ok(false));
    assert_eq!(runs(&d, "pages"), None);
    // an update brings it back, and so does the owner
    assert_eq!(bring(&mut d.clone(), "pages", 6, &SMALL), Ok(Put::Runs));
    switch(&mut d, AT, &name("pages"), false).unwrap();
    assert_eq!(runs(&d, "pages"), Some(5));
}

#[test]
fn what_a_version_does_not_use_is_no_longer_agreed_to() {
    let mut d = with("pages", 3, &LARGE);
    worked(&mut d, AT, &name("pages")).unwrap();
    assert_eq!(bring(&mut d, "pages", 4, &SMALL), Ok(Put::Runs));
    // it has not worked yet: the old one may come back with its rights
    let mut bad = d.clone();
    assert_eq!((failed(&mut bad, AT, &name("pages")), runs(&bad, "pages")), (Ok(true), Some(3)));
    worked(&mut d, AT, &name("pages")).unwrap();
    assert_eq!(bring(&mut d, "pages", 5, &LARGE), Ok(Put::Waits), "asks again");
    // a yes to other rights keeps the ones of the old version for its way back
    let other = Rights { io_pages: 2, web_kib: 50, timer_s: 60, memory_kib: 300, line: 1, ..Rights::NONE };
    let mut d = with("pages", 3, &LARGE);
    bring(&mut d, "pages", 4, &other).unwrap();
    agree(&mut d, "pages");
    assert_eq!(table(&d, AT).unwrap().programs[0].agreed, Rights { io_pages: 2, front_kib: 200, web_kib: 50, store_kib: 0, timer_s: 60, memory_kib: 300, line: 1, pages: 0, service_kib: 0 });
    assert_eq!((failed(&mut d, AT, &name("pages")), runs(&d, "pages")), (Ok(true), Some(3)));
    assert_eq!(either(&Rights { timer_s: 60, ..SMALL }, &Rights { timer_s: 30, ..SMALL }).timer_s, 30, "the shorter time is more");
}

#[test]
fn a_program_that_is_gone_leaves_only_its_floor() {
    let mut d = with("pages", 5, &SMALL);
    worked(&mut d, AT, &name("pages")).unwrap();
    remove(&mut d, AT, &name("pages")).unwrap();
    assert_eq!((runs(&d, "pages"), remove(&mut d, AT, &name("pages"))), (None, Err(Refusal::Unknown)));
    assert_eq!(bring(&mut d, "pages", 4, &SMALL), Err(Refusal::Old));
    assert_eq!(bring(&mut d, "pages", 5, &SMALL), Ok(Put::Waits), "and its rights are asked for again");
    remove(&mut d, AT, &name("pages")).unwrap();
    for n in ["a", "b", "c"] {
        assert_eq!(bring(&mut d, n, 1, &SMALL), Ok(Put::Waits));
    }
    assert_eq!(bring(&mut d.clone(), "pages", 4, &SMALL), Err(Refusal::Old), "unused places go first");
    assert_eq!(bring(&mut d, "d", 1, &SMALL), Ok(Put::Waits));
    assert_eq!(bring(&mut d, "e", 1, &SMALL), Err(Refusal::Full));
    agree(&mut d, "d");
    assert_eq!((runs(&d, "d"), runs(&d, "a")), (Some(1), None), "each its own place");
}

#[test]
fn damage_is_found_and_a_disk_that_does_not_answer_is_not_empty() {
    let mut d = with("pages", 3, &SMALL);
    bring(&mut d, "pages", 4, &SMALL).unwrap();
    let mut b = std::vec![0; wl::MAX_PACKAGE];
    let e = table(&d, AT).unwrap().programs[0];
    let mut bad = d.clone();
    bad.s.get_mut(&(slot(AT, 0, e.runs) + 2)).unwrap()[5] ^= 1;
    assert_eq!(load(&bad, AT, &name("pages"), &mut b), Err(Refusal::Damaged));
    assert_eq!(worked(&mut bad, AT, &name("pages")), Err(Refusal::Damaged));
    assert_eq!((failed(&mut bad, AT, &name("pages")), runs(&bad, "pages")), (Ok(true), Some(3)));
    // the way back is damaged: off, not a broken program
    let mut bad = d.clone();
    bad.s.get_mut(&(slot(AT, 0, 3 - e.runs) + 2)).unwrap()[5] ^= 1;
    assert_eq!(failed(&mut bad, AT, &name("pages")), Ok(false));
    assert_eq!(load(&d, AT, &name("pages"), &mut b[..900]), Err(Refusal::Damaged), "no room");
    d.deaf = true;
    let n = d.writes;
    assert_eq!((table(&d, AT), bring(&mut d, "x", 1, &SMALL), d.writes), (Err(Refusal::Disk), Err(Refusal::Disk), n));
}

#[test]
fn a_table_reads_back_and_no_changed_bit_does() {
    let mut d = with("pages", 3, &LARGE);
    bring(&mut d, "clock", 9, &Rights { io_pages: 1, timer_s: 600, line: 1, ..Rights::NONE }).unwrap();
    let s = table(&d, AT).unwrap().write();
    assert_eq!(Table::read(&s), Some(table(&d, AT).unwrap()));
    for i in 0..512 * 8 {
        let mut x = s;
        x[i / 8] ^= 1 << (i % 8);
        assert_eq!(Table::read(&x), None, "bit {i}");
    }
    // a right hash over a table that cannot be
    for (at, v) in [(16 + 48, 3), (16 + 48, 2), (16 + 49, 1), (16 + 50, 3)] {
        let mut x = s;
        x[at] = v;
        let h = sha256::digest(&x[..480]);
        x[480..].copy_from_slice(&h);
        assert_eq!(Table::read(&x), None, "byte {at} = {v}");
    }
}

/// One place of the table as it lies on the disk: the third number, and the byte with a bit for each yes.
fn on_disk(d: &Disk, place: usize) -> (u32, u8) {
    let s = table(d, AT).unwrap().write();
    let o = &s[16 + place * ENTRY..];
    (u32::from_le_bytes(o[24..28].try_into().unwrap()), o[51])
}

#[test]
fn pages_is_a_yes_and_service_has_its_number_where_the_largest_answer_lies() {
    // a program that serves accounts, with its five rights, and one that hands pages to the website
    let serves = Rights { io_pages: 16, service_kib: 700, store_kib: 16 * 1024, timer_s: 60, memory_kib: 2048, ..Rights::NONE };
    let hands = Rights { io_pages: 4, web_kib: 50, line: 1, pages: 1, ..Rights::NONE };
    let mut d = with("serves", 1, &serves);
    bring(&mut d, "hands", 1, &hands).unwrap();
    agree(&mut d, "hands");
    let t = table(&d, AT).unwrap();
    assert_eq!((t.programs[0].agreed, t.programs[1].agreed), (serves, hands));
    assert_eq!((t.programs[0].newer, t.programs[1].newer), (0, 0), "this kernel knows both");
    assert_eq!((on_disk(&d, 0), on_disk(&d, 1)), ((700, 4), (50, 1 | 2)));
    assert_eq!((runs(&d, "serves"), runs(&d, "hands")), (Some(1), Some(1)));
    // what a kernel from before wrote for `Web` and `Line` is what this one writes
    assert_eq!(on_disk(&with("old", 1, &Rights { pages: 0, ..hands }), 0), (50, 1));

    // each of the two is asked for on its own
    for more in [Rights { pages: 1, ..SMALL }, Rights { service_kib: 1, ..SMALL }] {
        let mut d = with("pages", 3, &SMALL);
        assert_eq!(bring(&mut d, "pages", 4, &more), Ok(Put::Waits));
        assert_eq!(runs(&d, "pages"), Some(3));
        agree(&mut d, "pages");
        assert_eq!((runs(&d, "pages"), bring(&mut d, "pages", 5, &SMALL)), (Some(4), Ok(Put::Runs)), "less asks nobody");
    }
    // a larger answer is more, a smaller one is not
    let mut d = with("serves", 1, &serves);
    assert_eq!(bring(&mut d, "serves", 2, &Rights { service_kib: 699, ..serves }), Ok(Put::Runs));
    assert_eq!(bring(&mut d, "serves", 3, &Rights { service_kib: 701, ..serves }), Ok(Put::Waits));

    // "it is the number of `Service`" about no number: no kernel writes that
    let mut s = table(&d, AT).unwrap().write();
    s[16 + 24..16 + 28].fill(0);
    let h = sha256::digest(&s[..480]);
    s[480..].copy_from_slice(&h);
    assert_eq!(Table::read(&s), None);
}

#[test]
fn from_web_to_service_the_owner_agrees_to_one_of_the_two() {
    let web = Rights { io_pages: 2, web_kib: 50, ..Rights::NONE };
    let service = Rights { io_pages: 2, service_kib: 40, ..Rights::NONE };
    for (old, new) in [(web, service), (service, web)] {
        let mut d = with("shop", 3, &old);
        worked(&mut d, AT, &name("shop")).unwrap();
        assert_eq!(bring(&mut d, "shop", 4, &new), Ok(Put::Waits), "a smaller number of the other right is still the other right");
        agree(&mut d, "shop");
        // the table has one place for the two, so what was agreed to is the new one alone
        assert_eq!((table(&d, AT).unwrap().programs[0].agreed, runs(&d, "shop")), (new, Some(4)));
        // and the version before does not come back by itself: the program is off
        assert_eq!((failed(&mut d, AT, &name("shop")), runs(&d, "shop")), (Ok(false), None));
        assert_eq!(bring(&mut d, "shop", 5, &old), Ok(Put::Waits), "the owner is asked");
    }
    // a package without either keeps what the version before may come back with
    let mut d = with("shop", 3, &service);
    bring(&mut d, "shop", 4, &Rights { io_pages: 3, ..Rights::NONE }).unwrap();
    agree(&mut d, "shop");
    assert_eq!(table(&d, AT).unwrap().programs[0].agreed, Rights { io_pages: 3, service_kib: 40, ..Rights::NONE });
    assert_eq!((failed(&mut d, AT, &name("shop")), runs(&d, "shop")), (Ok(true), Some(3)));
    // the rule itself, not only what the table keeps of it: the new one of the two stands alone
    assert_eq!((either(&web, &service), either(&service, &web)), (service, web));
    // the same right twice: the larger number stays for the way back
    assert_eq!(either(&service, &Rights { service_kib: 9, ..service }), service);
    assert_eq!(either(&web, &Rights { web_kib: 90, ..web }).web_kib, 90);
    assert_eq!(either(&web, &Rights { web_kib: 9, ..web }), web);
    assert_eq!(either(&Rights { pages: 1, ..web }, &web).pages, 1);
}

/// The bytes that an older kernel finds after a newer one: a program with a yes that the older one does not know.
fn from_a_newer_kernel(d: &mut Disk, n: &str, bit: u8) {
    let t = table(d, AT).unwrap();
    let mut s = t.write();
    s[16 + t.place(&name(n)).unwrap() * ENTRY + 51] |= bit;
    let h = sha256::digest(&s[..480]);
    s[480..].copy_from_slice(&h);
    d.s.insert(AT + (t.number & 1), s);
}

#[test]
fn what_a_newer_kernel_agreed_to_is_kept_and_does_not_run() {
    for bit in [8, 0x80] {
        let mut d = with("pages", 3, &SMALL);
        bring(&mut d, "clock", 9, &SMALL).unwrap();
        agree(&mut d, "clock");
        bring(&mut d, "clock", 10, &LARGE).unwrap();
        from_a_newer_kernel(&mut d, "clock", bit);
        let (clock, h) = (name("clock"), waiting(&d, "clock").unwrap());
        let before = table(&d, AT).unwrap().programs[1];

        // it is there, it does not run, and nothing changes it
        assert_eq!((runs(&d, "pages"), runs(&d, "clock"), before.installed()), (Some(3), None, true));
        let n = d.writes;
        assert_eq!(bring(&mut d, "clock", 11, &SMALL), Err(Refusal::Newer));
        assert_eq!(accept(&mut d, AT, &clock, &h), Err(Refusal::Newer));
        assert_eq!(worked(&mut d, AT, &clock), Err(Refusal::Newer));
        assert_eq!(failed(&mut d, AT, &clock), Err(Refusal::Newer));
        assert_eq!(switch(&mut d, AT, &clock, true), Err(Refusal::Newer));
        assert_eq!(load(&d, AT, &clock, &mut std::vec![0; wl::MAX_PACKAGE]), Err(Refusal::Newer));
        assert_eq!(d.writes, n);

        // the others go on, and what they write keeps it as it was, the unknown yes too
        assert_eq!((bring(&mut d, "pages", 4, &SMALL), runs(&d, "pages")), (Ok(Put::Runs), Some(4)));
        let t = table(&d, AT).unwrap();
        assert_eq!((t.programs[1], t.write()[16 + ENTRY + 51]), (before, bit));

        // the owner may take it away, and bring it anew
        remove(&mut d, AT, &clock).unwrap();
        assert_eq!(table(&d, AT).unwrap().programs[1], Entry { name: clock, floor: before.floor, ..Entry::FREE });
        assert_eq!(bring(&mut d, "clock", 11, &SMALL), Ok(Put::Waits));
    }
}

#[test]
fn a_disk_that_loses_what_it_kept_for_itself_changes_nothing() {
    let first = with("pages", 4, &SMALL);
    let mut whole = Disk { log: Vec::new(), ..first.clone() };
    bring(&mut whole, "pages", 5, &SMALL).unwrap();
    bring(&mut whole, "pages", 6, &SMALL).unwrap(); // over the half that was whole before
    bring(&mut whole, "clock", 1, &SMALL).unwrap();
    let all = whole.after_a_cut(&first);
    let mut seen = [0; 7];
    for (k, d) in all.iter().enumerate() {
        let t = table(d, AT).unwrap();
        for (i, e) in t.programs.iter().enumerate() {
            for half in [1, 2] {
                assert!(*e.hash(half) == NONE || look(d, AT, &t, i, half).is_ok(), "state {k}: place {i} half {half}");
            }
        }
        seen[runs(d, "pages").unwrap() as usize] += 1;
    }
    assert!(seen[4] > 0 && seen[5] > 0 && seen[6] > 0);
    // what was called done is there even if the cache is lost at once
    assert_eq!(table(&all[all.len() - 5], AT), table(&whole, AT));
}

type Step = fn(&mut Disk) -> bool;

#[test]
fn the_power_may_go_at_every_write() {
    let steps: [(&str, Step); 8] = [
        ("same rights", |d| bring(d, "pages", 6, &SMALL).is_ok()),
        ("more rights", |d| bring(d, "pages", 6, &LARGE).is_ok()),
        ("another program", |d| bring(d, "clock", 1, &SMALL).is_ok()),
        ("yes", |d| waiting(d, "wait").is_some_and(|h| accept(d, AT, &name("wait"), &h).is_ok())),
        ("worked", |d| worked(d, AT, &name("pages")).is_ok()),
        ("failed", |d| failed(d, AT, &name("pages")).is_ok()),
        ("off", |d| switch(d, AT, &name("pages"), true).is_ok()),
        ("remove", |d| remove(d, AT, &name("pages")).is_ok()),
    ];
    // two versions of one program, and a second program that waits
    let mut first = with("pages", 4, &SMALL);
    bring(&mut first, "pages", 5, &SMALL).unwrap();
    bring(&mut first, "wait", 2, &LARGE).unwrap();
    first.writes = 0;
    let mut cuts = 0;
    for (what, step) in steps {
        let mut whole = first.clone();
        assert!(step(&mut whole), "{what}");
        let (old, new) = (table(&first, AT).unwrap(), table(&whole, AT).unwrap());
        assert_ne!(old, new, "{what}");
        for n in 1..=whole.writes {
            let mut d = Disk { left: Some(n), ..first.clone() };
            let said = step(&mut d);
            d.left = None;
            cuts += 1;
            let t = table(&d, AT).unwrap();
            assert!(!said, "{what}, write {n}: a write that did not hold was called good");
            // what ran before still runs, and everything the table names is whole
            assert_eq!((runs(&d, "pages"), waiting(&d, "wait")), (Some(5), waiting(&first, "wait")), "{what}, write {n}");
            for (i, e) in t.programs.iter().enumerate() {
                for half in [1, 2] {
                    assert!(*e.hash(half) == NONE || look(&d, AT, &t, i, half).is_ok(), "{what}, write {n}: place {i} half {half}");
                }
            }
            // and the same step works after the restart
            assert!(step(&mut d), "{what}, write {n}: again");
            let after = table(&d, AT).unwrap();
            assert_eq!(after.programs, new.programs, "{what}, write {n}");
        }
    }
    assert!(cuts > 60, "{cuts}");
}
