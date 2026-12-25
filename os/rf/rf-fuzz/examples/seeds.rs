// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Writes the seed corpus: `cargo run -p rf-fuzz --example seeds -- <directory>`.
//! One file per seed, in a directory per fuzz target. Every seed is made up; see
//! `tests/support/mod.rs`.

#[path = "../tests/support/mod.rs"]
mod support;

use std::path::PathBuf;

fn main() {
    let Some(dir) = std::env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("usage: seeds <directory>");
        std::process::exit(2);
    };
    let seeds = support::seeds();
    for s in &seeds {
        let into = dir.join(s.target);
        std::fs::create_dir_all(&into).expect("the directory can be made");
        std::fs::write(into.join(&s.name), &s.bytes).expect("the seed can be written");
    }
    println!("{} seeds written under {}", seeds.len(), dir.display());
}
