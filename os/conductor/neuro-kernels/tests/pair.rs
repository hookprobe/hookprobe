// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `neuro_kernels::pair`: two closures, each run exactly once, with a helper, without one, and with one that
//! comes and goes; and a packed matrix cut by rows gives the whole matrix's values.
use neuro_kernels::pair::Mate;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn work(seed: u64, n: u64) -> u64 {
    (0..n).fold(seed, |a, i| a.rotate_left(7) ^ i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

#[test]
fn without_a_helper_the_lead_runs_both_pieces() {
    let mate = Mate::new();
    let (mut a, mut b) = (0u64, 0u64);
    for i in 0..1000 {
        mate.join(|| a = a.wrapping_add(work(i, 10)), || b = b.wrapping_add(work(i, 20)));
    }
    let (ea, eb) = (0..1000).fold((0u64, 0u64), |(x, y), i| (x.wrapping_add(work(i, 10)), y.wrapping_add(work(i, 20))));
    assert_eq!((a, b), (ea, eb));
    assert_eq!(mate.helped(), 0);
    assert!(!mate.help(), "nothing is posted between joins");
}

#[test]
fn with_a_helper_each_piece_runs_exactly_once_and_the_sums_are_the_same() {
    let mate = Mate::new();
    let stop = AtomicBool::new(false);
    let (mut out_a, mut out_b) = (vec![0u64; 20_000], vec![0u64; 20_000]);
    let runs_b = AtomicU64::new(0);
    std::thread::scope(|s| {
        s.spawn(|| mate.serve(|| stop.load(Ordering::Acquire)));
        for (i, (a, b)) in out_a.iter_mut().zip(out_b.iter_mut()).enumerate() {
            // Uneven pieces, so that the helper sometimes wins the second piece and sometimes does not.
            let (na, nb) = ((i % 7) as u64 * 300, (i % 5) as u64 * 300);
            mate.join(
                || *a = work(i as u64, na),
                || {
                    runs_b.fetch_add(1, Ordering::Relaxed);
                    *b = work(i as u64 ^ 0xabc, nb)
                },
            );
        }
        stop.store(true, Ordering::Release);
    });
    for (i, (a, b)) in out_a.iter().zip(&out_b).enumerate() {
        assert_eq!(*a, work(i as u64, (i % 7) as u64 * 300));
        assert_eq!(*b, work(i as u64 ^ 0xabc, (i % 5) as u64 * 300));
    }
    assert_eq!(runs_b.load(Ordering::Relaxed), 20_000, "every second piece ran once");
    println!("the helper ran {} of 20000 second pieces", mate.helped());
}

#[test]
fn a_helper_that_comes_and_goes_changes_nothing() {
    let mate = Mate::new();
    let done = AtomicBool::new(false);
    let mut out = vec![(0u64, 0u64); 5_000];
    std::thread::scope(|s| {
        s.spawn(|| {
            // Serve in short bursts with pauses, until the lead is finished.
            let mut n = 0u32;
            while !done.load(Ordering::Acquire) {
                let mut left = 200;
                mate.serve(|| {
                    left -= 1;
                    left == 0
                });
                n += 1;
                if n.is_multiple_of(3) {
                    std::thread::yield_now();
                }
            }
        });
        for (i, o) in out.iter_mut().enumerate() {
            let (mut x, mut y) = (0u64, 0u64);
            mate.join(|| x = work(i as u64, 500), || y = work(!(i as u64), 500));
            *o = (x, y);
        }
        done.store(true, Ordering::Release);
    });
    for (i, o) in out.iter().enumerate() {
        assert_eq!(*o, (work(i as u64, 500), work(!(i as u64), 500)));
    }
}

#[test]
fn a_second_lead_on_a_busy_slot_runs_its_own_pieces() {
    let mate = Mate::new();
    let (mut inner_a, mut inner_b, mut outer_b) = (0u64, 0u64, 0u64);
    // The outer join has posted its second piece while its first runs: a join inside it finds the slot in use.
    mate.join(
        || mate.join(|| inner_a = work(1, 50), || inner_b = work(2, 50)),
        || outer_b = work(3, 50),
    );
    assert_eq!((inner_a, inner_b, outer_b), (work(1, 50), work(2, 50), work(3, 50)));
}

/// The kernel hands the engine a zeroed page as the slot (`MATE_PAGE`): that must be an empty `Mate`.
#[test]
fn zeroed_memory_is_an_empty_mate() {
    assert_eq!(std::mem::size_of::<Mate>(), 32);
    #[repr(C, align(4096))]
    struct Page([u64; 512]);
    let page = Page([0; 512]);
    // SAFETY: the page is aligned for and larger than a `Mate`, lives for the test, and all-zero bytes are a
    // valid `Mate` (a null `AtomicPtr` and a zero `AtomicU32`), which is the promise under test.
    let mate: &Mate = unsafe { &*(page.0.as_ptr() as *const Mate) };
    let fresh = Mate::new();
    // SAFETY: plain bytes of a live value; `Mate` is `repr(C)` and its padding, if any, was written as zero by
    // neither side, so only the fields' bytes are compared.
    let bytes = |m: &Mate| unsafe { std::slice::from_raw_parts(m as *const Mate as *const u8, 32) }.to_vec();
    assert_eq!(bytes(mate), bytes(&fresh), "Mate::new() is not all zero");
    assert_eq!(mate.helped(), 0);
    assert!(!mate.help(), "an empty slot has nothing to run");
    let (mut a, mut b) = (0, 0);
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| mate.serve(|| stop.load(Ordering::Acquire)));
        for i in 0..2000u64 {
            mate.join(|| a += i, || b += 2 * i);
        }
        stop.store(true, Ordering::Release);
    });
    assert_eq!((a, b), (1_999_000, 3_998_000));
    // The kernel reads the count of helped pieces as a `u32` at offset 8 of the page (`smp::pair_helped`, #1940).
    // SAFETY: an aligned `u32` inside the live page.
    let at8 = unsafe { std::ptr::read_volatile((page.0.as_ptr() as *const u8).add(8) as *const u32) };
    assert_eq!(at8, mate.helped(), "the helped count is not the u32 at offset 8");
    // While a helper serves, the count of helpers is the `u32` at offset 12; it is 0 again afterwards.
    // SAFETY: an aligned `u32` inside the live page.
    let at12 = || unsafe { std::ptr::read_volatile((page.0.as_ptr() as *const u8).add(12) as *const u32) };
    assert_eq!((at12(), mate.helpers()), (0, 0), "no helper is serving after the scope");
    let stop2 = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| mate.serve(|| stop2.load(Ordering::Acquire)));
        while mate.helpers() == 0 {
            std::thread::yield_now();
        }
        assert_eq!(at12(), 1);
        stop2.store(true, Ordering::Release);
    });
    assert_eq!(at12(), 0);
    assert_eq!(page.0[4..], [0u64; 508], "nothing beyond the 32 bytes is written");
    assert_eq!(page.0[3], 0, "the last word stays zero");
    // The word for a helper core that is gone is the `u32` at offset 24: core 0 may write it there.
    // SAFETY: an aligned `u32` inside the live page; nothing else uses the page now.
    unsafe { std::ptr::write_volatile((page.0.as_ptr() as *mut u8).add(24) as *mut u32, 1) };
    assert!(mate.lost());
    mate.begin();
    assert!(!mate.lost());
    assert_eq!(page.0[3], 0);
    // The cap on parts for work on a single column is the `u32` at offset 28; 0 is no cap.
    let stop3 = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| mate.serve(|| stop3.load(Ordering::Acquire)));
        }
        while mate.helpers() < 2 {
            std::thread::yield_now();
        }
        assert_eq!((mate.helpers_for(false), mate.helpers_for(true)), (2, 2));
        mate.set_lone_parts(2);
        // SAFETY: an aligned `u32` inside the live page.
        assert_eq!(unsafe { std::ptr::read_volatile((page.0.as_ptr() as *const u8).add(28) as *const u32) }, 2);
        assert_eq!((mate.helpers_for(false), mate.helpers_for(true)), (2, 1));
        mate.set_lone_parts(1);
        assert_eq!((mate.helpers_for(false), mate.helpers_for(true)), (2, 0));
        mate.set_lone_parts(0);
        assert_eq!(mate.helpers_for(true), 2);
        stop3.store(true, Ordering::Release);
    });
}

/// A helper core that dies inside a piece: it took the piece and never finishes it. The lead waits until the
/// supervisor marks the slots lost, then returns with the piece unfinished and says so; the slots serve the
/// next job as new ones.
#[test]
fn a_lead_gives_up_a_piece_of_a_helper_reported_gone() {
    let mate = Mate::new();
    let (died, release) = (AtomicBool::new(false), AtomicBool::new(false));
    let (mut a, mut b) = (0u64, 0u64);
    std::thread::scope(|s| {
        // The helper: takes one piece and "dies" in it (the closure blocks until the test ends, and by then
        // writes nothing: on a device the core never resumes it).
        s.spawn(|| {
            while !mate.help() {
                std::thread::yield_now();
            }
        });
        // The supervisor: once the helper is inside the piece, mark the slots lost.
        s.spawn(|| {
            while !died.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            // SAFETY: the only helper is blocked inside its piece and touches nothing of the lead's from here on.
            unsafe { mate.mark_lost() };
        });
        mate.begin();
        mate.join(
            // The lead's own piece lasts until the helper is inside the other one, so that one is not taken back.
            || {
                while !died.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                a = 1;
            },
            || {
                died.store(true, Ordering::Release);
                while !release.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
            },
        );
        // The lead is back although the helper never finished.
        assert!(mate.lost());
        release.store(true, Ordering::Release);
    });
    assert_eq!(a, 1);
    // The next job starts clean: nothing is lost, and with no helper the lead runs both pieces itself. (Here
    // the test's helper did return in the end and left its mark in the slot, which a core that is gone never
    // does; the lead then simply does not post there.)
    mate.begin();
    assert!(!mate.lost());
    mate.join(|| a = 2, || b = 3);
    assert_eq!((a, b), (2, 3));
    assert!(!mate.lost());
}

/// A helper that has started a piece and is slow (on a device: a helper core that stalls). The lead does not
/// go on with a half-written result: `join` returns only when the piece is finished. A helper that never
/// finishes therefore looks to core 0 like a lead that hangs, which the deadline ends
/// (`conductor-mock/tests/long_calls.rs`).
#[test]
fn the_lead_waits_for_a_piece_the_helper_has_started() {
    let mate = Mate::new();
    let (release, started, returned, stop) = (AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false));
    let mut value = 0u64;
    std::thread::scope(|s| {
        s.spawn(|| mate.serve(|| stop.load(Ordering::Acquire)));
        s.spawn(|| {
            // Core 0's view: the piece was started, time passes, and the lead has not returned.
            while !started.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!returned.load(Ordering::Acquire), "the lead went on while the helper held a piece");
            release.store(true, Ordering::Release);
        });
        // The lead's own piece takes long enough for the helper to take the other one, every time.
        mate.join(
            || {
                while !started.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
            },
            || {
                started.store(true, Ordering::Release);
                while !release.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                value = 7;
            },
        );
        returned.store(true, Ordering::Release);
        stop.store(true, Ordering::Release);
    });
    assert_eq!(value, 7);
    assert_eq!(mate.helped(), 1, "the helper, not the lead, ran the second piece");
}

/// Three pieces: each runs exactly once with no helper, one helper and two helpers, and with two helpers all
/// three cores take part.
#[test]
fn three_pieces_run_once_each_with_any_number_of_helpers() {
    for helpers in 0..=3usize {
        let mate = Mate::new();
        let stop = AtomicBool::new(false);
        let runs = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
        let mut sums = [0u64; 3];
        std::thread::scope(|s| {
            for _ in 0..helpers {
                s.spawn(|| mate.serve(|| stop.load(Ordering::Acquire)));
            }
            while mate.helpers() < helpers.min(neuro_kernels::pair::MAX_HELPERS) {
                std::thread::yield_now();
            }
            for i in 0..6000u64 {
                let [a, b, c] = &mut sums;
                mate.join3(
                    || {
                        runs[0].fetch_add(1, Ordering::Relaxed);
                        *a = a.wrapping_add(work(i, 200 + (i % 3) * 400));
                    },
                    || {
                        runs[1].fetch_add(1, Ordering::Relaxed);
                        *b = b.wrapping_add(work(i ^ 1, 200 + (i % 5) * 300));
                    },
                    || {
                        runs[2].fetch_add(1, Ordering::Relaxed);
                        *c = c.wrapping_add(work(i ^ 2, 200 + (i % 7) * 200));
                    },
                );
            }
            stop.store(true, Ordering::Release);
        });
        let want = (0..6000u64).fold([0u64; 3], |[x, y, z], i| [x.wrapping_add(work(i, 200 + (i % 3) * 400)), y.wrapping_add(work(i ^ 1, 200 + (i % 5) * 300)), z.wrapping_add(work(i ^ 2, 200 + (i % 7) * 200))]);
        assert_eq!(sums, want, "{helpers} helpers");
        assert_eq!(runs.each_ref().map(|r| r.load(Ordering::Relaxed)), [6000; 3], "{helpers} helpers: every piece ran once");
        assert_eq!(mate.helpers(), 0, "{helpers} helpers: none serving after the scope");
        if helpers == 0 {
            assert_eq!(mate.helped(), 0);
        }
        println!("{helpers} helpers ran {} of 12000 posted pieces", mate.helped());
    }
}
