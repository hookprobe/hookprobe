// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The speed test on the build host: `cargo run --release -p hsde-store --example speed`. The figures are this
//! computer's, never a CM5's. On the device the kernel calls `probe::row` with its own clock.
use hsde_store::probe::{row, Work, WIDTHS};

fn main() {
    let mut memory = vec![0u8; 16 << 20];
    let mut work = Box::new(Work::new());
    let start = std::time::Instant::now();
    let mut clock = || start.elapsed().as_nanos() as u64;
    println!("nanoseconds for 1,000 numbers, middle of 9 runs");
    println!("width  pack  interleaved  plain  filter  group  wrong");
    for w in WIDTHS {
        let runs: Vec<_> = (0..9).filter_map(|_| row(w, &mut memory, &mut work, &mut clock)).collect();
        let mid = |f: &dyn Fn(&hsde_store::probe::Row) -> u64| {
            let mut v: Vec<u64> = runs.iter().map(|r| f(r) * 1000 / r.numbers).collect();
            v.sort_unstable();
            v[v.len() / 2]
        };
        let wrong: u32 = runs.iter().map(|r| r.wrong).sum();
        println!(
            "{w:>5} {:>5} {:>12} {:>6} {:>7} {:>6} {wrong:>6}",
            mid(&|r| r.pack), mid(&|r| r.interleaved), mid(&|r| r.plain), mid(&|r| r.filter), mid(&|r| r.group)
        );
    }
}
