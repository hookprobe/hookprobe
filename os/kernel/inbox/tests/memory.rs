// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A kernel whose memory never comes back: what an open inbox takes must not grow, whoever sends whatever, and a call may not take much.

use inbox::{Answer::*, *};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// Bytes taken and not given back, and the most of that.
    static NOW: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
}
struct Counting;
// SAFETY: every call goes to the system's allocator as it is
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let (now, most) = NOW.get();
        let now = now + l.size() as isize;
        NOW.set((now, most.max(now)));
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let (now, most) = NOW.get();
        NOW.set((now - l.size() as isize, most));
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static COUNTING: Counting = Counting;

/// What `f` keeps, and the most it had at a time.
fn takes<T>(f: impl FnOnce() -> T) -> (T, isize, isize) {
    let (before, _) = NOW.get();
    NOW.set((before, before));
    let out = f();
    let (now, most) = NOW.get();
    (out, now - before, most - before)
}

struct Plain(Vec<u8>);
impl Store for Plain {
    fn blocks(&self) -> u32 {
        (self.0.len() / BLOCK) as u32
    }
    fn read(&mut self, block: u32, out: &mut [u8]) -> bool {
        let at = block as usize * BLOCK;
        out.copy_from_slice(&self.0[at..at + out.len()]);
        true
    }
    fn write(&mut self, block: u32, data: &[u8]) -> bool {
        let at = block as usize * BLOCK;
        self.0[at..at + data.len()].copy_from_slice(data);
        true
    }
    fn flush(&mut self) -> bool {
        true
    }
}
/// As long as the real one.
struct Longer;
impl Seal for Longer {
    fn generation(&self) -> u32 {
        1
    }
    fn seal(&mut self, _: u64, message: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(message.len() + SEALING);
        out.extend(message);
        out.resize(message.len() + SEALING, 1);
        Some(out)
    }
}

/// What lies behind the key pair in 64 MiB: 4,853 places, and one always stays free.
const BLOCKS: usize = 131_072 - 32;
/// What the kernel lends for a call.
const LENT: isize = 200 * 1024;

#[test]
fn nothing_is_left_behind() {
    let form = format!("name=Ada&email=ada@garden.example&subject=demo&message={}", "%F0%9F%98%80".repeat(2000));
    let said = Said::read(form.as_bytes());
    let day = |n: u64| Time { up: n * 86_400 + n, clock: Some(1_900_000_000 + n * 86_400 + n) };
    let disk = Plain(vec![0; BLOCKS * BLOCK]);
    let (mut opening, ..) = takes(|| Opening::new(disk, 8).unwrap());
    while !opening.step(64).unwrap() {}
    let ((mut inbox, _), kept, most) = takes(|| opening.done().unwrap());
    assert!(kept == 0 && most < LENT);
    let all = inbox.taken().1;
    assert_eq!(all, 4852);
    let of_all = Cell::new(0);
    let call = |what: &str, f: &mut dyn FnMut()| {
        let ((), kept, most) = takes(f);
        assert_eq!(kept, 0, "{what} keeps memory");
        of_all.set(of_all.get().max(most));
        assert!(most < LENT, "{what} takes {most} bytes");
    };
    // a year of nothing but full days: the limits of a day hold, and nothing of them stays
    let (mut n, mut stored) = (0, 0);
    while stored < 300 {
        n += 1;
        for k in 0..ALL_DAY as u64 + 20 {
            let time = Time { up: day(n).up + k * 130, clock: None };
            call("a form", &mut || stored += usize::from(inbox.accept(&said, Some([10, 0, (k >> 8) as u8, k as u8].into()), time, k as u32, &mut Longer) == Thanks));
        }
    }
    assert_eq!((stored, inbox.taken().0), (300, 300));
    for wrong in [&b"name=%"[..], b"", b"more=x&name=a&email=b&subject=c&message=d"] {
        let said = Said::read(wrong);
        call("a form that is wrong", &mut || { inbox.accept(&said, None, day(n), 1, &mut Longer); });
        assert_eq!(inbox.taken().0, 300, "it is stored");
    }
    // the store until it is full, past the limits: by opening it again and again
    let mut last = u64::MAX;
    call("a page of the list", &mut || for _ in 0..50 { last = inbox.before(last).unwrap().id });
    call("reading one", &mut || assert!(inbox.sealed(last).is_some()));
    call("an answer", &mut || assert_eq!(inbox.answered(last, day(n)), Done::Yes));
    call("deleting one", &mut || assert_eq!(inbox.delete(last), Done::Yes));
    call("tidying", &mut || assert!(inbox.tidy(day(n + 1))));
    call("the list", &mut || assert_eq!(inbox.list().len(), 299));
    assert_eq!(inbox.before(0), None);
    let list = inbox.list();
    assert!(list.iter().zip(&list[1..]).all(|(a, b)| inbox.before(a.id) == Some(*b)) && inbox.before(u64::MAX) == Some(list[0]));
    println!("the most that one call took: {} bytes", of_all.get());

    // full: each place but one holds a message
    let mut disk = inbox.close();
    while stored < 4_852 {
        let ((mut inbox, _), ..) = takes(|| Inbox::open(disk, 8).unwrap());
        for k in 0..ALL_HOUR as u32 {
            stored += usize::from(inbox.accept(&said, None, Time { up: 1, clock: None }, k, &mut Longer) == Thanks);
        }
        disk = inbox.close();
    }
    let mut opening = Opening::new(disk, 8).unwrap();
    while !opening.step(64).unwrap() {}
    let ((mut inbox, _), kept, most) = takes(|| opening.done().unwrap());
    assert!(kept == 0 && most < LENT, "opening a full store takes {most} bytes and keeps {kept}");
    call("a form for a full store", &mut || { inbox.accept(&said, None, day(1), 1, &mut Longer); });
    call("the list of a full store", &mut || assert!(inbox.list().len() > 4_800));
    for n in 0..3 {
        call("tidying a full store", &mut || { inbox.tidy(Time { up: n * 3600, clock: Some(2_000_000_000 + n * 3600) }); });
    }
}
