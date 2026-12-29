// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Writes a made-up recording to a file, to try `replay` on:
//!
//! ```text
//! cargo run --release -p capture-replay --example synth -- <file> [u8|i8|i16le|f32le] [seconds] [Q gain in percent]
//! ```
//!
//! 8 MS/s around 866.4 MHz, noise, and a made-up link on the EU868 channel plan that
//! comes on air 0.4 s in and goes off 0.4 s before the end. Nothing in it comes from a
//! receiver or a transmitter; see `tests/support/mod.rs`. With a Q gain under 100 the
//! made-up receiver's two branches differ, to try `replay --correct` on.

#[path = "../tests/support/mod.rs"]
mod support;

use capture_replay::Format;
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(path), format, seconds) = (args.first(), args.get(1).map_or(Some(Format::I8), |f| Format::from_name(f)), args.get(2).map_or(Some(2), |s| s.parse::<u64>().ok())) else {
        eprintln!("usage: synth <file> [u8|i8|i16le|f32le] [seconds] [Q gain in percent]");
        std::process::exit(2);
    };
    let q_gain_pct = args.get(3).map_or(Some(100), |g| g.parse::<i64>().ok().filter(|g| (1..=100).contains(g)));
    let (Some(format), Some(seconds), Some(q_gain_pct)) = (format, seconds.filter(|s| (1..=60).contains(s)), q_gain_pct) else {
        eprintln!("the format is one of u8, i8, i16le, f32le; the length is 1 to 60 seconds; Q's gain is 1 to 100 percent");
        std::process::exit(2);
    };
    let until_us = seconds * 1_000_000 - 400_000;
    let synth = support::Synth { q_gain_pct, ..support::Synth::new(1, seconds * support::RATE as u64, Some((400_000, until_us))) };
    let mut file = std::io::BufWriter::new(std::fs::File::create(path).expect("the file can be made"));
    let mut written = 0u64;
    synth.bytes(format, 1 << 16, |bytes| {
        file.write_all(bytes).expect("the file can be written");
        written += bytes.len() as u64;
    });
    file.flush().expect("the file can be written");
    let (low, high) = support::link_band_hz();
    println!("{written} bytes written to {path}");
    println!("replay it with:");
    println!(
        "  --format {} --rate {} --centre {} --expect elrs:400:{}:{low}:{high}",
        ["u8", "i8", "i16le", "f32le"][[Format::U8, Format::I8, Format::I16Le, Format::F32Le].iter().position(|f| *f == format).unwrap()],
        support::RATE,
        support::CENTRE_HZ,
        until_us / 1_000,
    );
}
