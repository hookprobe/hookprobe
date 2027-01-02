#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Samples of one channel near 868 MHz through os/rf/adsl-decoder's `signal`. The checks are here and not in
// os/rf/rf-fuzz. The first two bytes say the rate and whether the rest is samples as they stand or packets to put on
// air. What must hold:
//   - any samples at all stop nothing, every one is counted, and the pieces they come in do not matter;
//   - packets put on air here with nothing else come out once each, in order, as they were sent, and each ends within a
//     bit of where it was ended.
use adsl_decoder::{check_sequence, read, signal::{Reader, Received, SYNC}};
use libfuzzer_sys::fuzz_target;

fn heard(rate: u32, samples: &[[i16; 2]], piece: usize) -> (Vec<Received>, adsl_decoder::signal::Stats) {
    let mut reader = Reader::new(rate).unwrap();
    let mut out = Vec::new();
    samples.chunks(piece).for_each(|part| reader.push(part, |r| out.push(r)));
    (out, reader.stats())
}

/// 24 bytes behind a length, under the key number that says "not scrambled".
fn packet(data: &[u8; 20]) -> [u8; 25] {
    let mut out = [0; 25];
    (out[0], out[1]) = (24, 0x61);
    out[2..22].copy_from_slice(data);
    let check = check_sequence(&out[1..22]);
    out[22..].copy_from_slice(&check.to_be_bytes()[1..]);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&[how, piece], rest)) = data.split_first_chunk() else { return };
    // 4, 6, … 20 samples a chip
    let per_chip = 4 + 2 * (how as usize % 9);
    let rate = per_chip as u32 * 100_000;
    let (mut samples, mut sent) = (Vec::new(), Vec::new());
    if how & 0x80 == 0 {
        samples.extend(rest.as_chunks::<4>().0.iter().map(|[a, b, c, d]| [i16::from_le_bytes([*a, *b]), i16::from_le_bytes([*c, *d])]));
    } else {
        let mut phase = 0.0f64;
        for [height, gap, tuned, data @ ..] in rest.as_chunks::<23>().0.iter().take(6) {
            // silence of two bits or more, then a carrier up to 20 kHz off its place
            samples.resize(samples.len() + 4 * per_chip + *gap as usize, [0; 2]);
            let height = 500.0 + 100.0 * *height as f64;
            let off = (*tuned as i8) as f64 * 160.0;
            let bytes = packet(data);
            let bits = [0x55, 0x55].iter().chain(&SYNC).chain(&bytes).flat_map(|byte| (0..8).rev().map(move |k| byte >> k & 1 == 1));
            for up in bits.flat_map(|one| [!one, one]) {
                for _ in 0..per_chip {
                    phase += core::f64::consts::TAU * (off + if up { 50_000.0 } else { -50_000.0 }) / rate as f64;
                    samples.push([(height * phase.cos()) as i16, (height * phase.sin()) as i16]);
                }
            }
            sent.push((read(&bytes).expect("a packet made as the document says"), samples.len() as u64 - 1));
        }
        samples.resize(samples.len() + 4 * per_chip, [0; 2]);
    }
    let whole = heard(rate, &samples, usize::MAX);
    assert_eq!(whole, heard(rate, &samples, 1 + piece as usize));
    let (out, stats) = whole;
    assert_eq!((stats.samples, stats.packets), (samples.len() as u64, out.len() as u64));
    assert!(stats.packets <= stats.tries);
    if how & 0x80 != 0 {
        assert_eq!(out.len(), sent.len());
        for (r, (packet, end)) in out.iter().zip(&sent) {
            assert_eq!(r.packet, *packet);
            assert!(r.last_sample.abs_diff(*end) <= 2 * per_chip as u64, "{} {end}", r.last_sample);
        }
    }
});
