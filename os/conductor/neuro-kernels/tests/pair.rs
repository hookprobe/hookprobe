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
