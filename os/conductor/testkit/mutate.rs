// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A mutator for tests: damaged copies of valid messages, the same ones on every run.
//!
//! It is not a coverage-guided fuzzer and does not replace one (that one is `os/conductor/fuzz`). It starts from messages the code accepts and
//! changes them the way a hostile sender would (a bit, a length field, a cut, a part of another message), so
//! most of what it makes gets past the first check of a parser, which random bytes do not. Each test crate
//! includes this file with `#[path]`; nothing ships from it.
//!
//! The number of rounds is `HEQK_MUTATE_ROUNDS` (default [`ROUNDS`]); a larger number is for a long local run.
//! The coverage-guided fuzzer is `os/conductor/fuzz`; `HEQK_MUTATE_SEEDS` writes these corpora out as its seeds.
#![allow(dead_code)]

/// Rounds for each target when the environment does not say.
pub const ROUNDS: usize = 20_000;

pub fn rounds() -> usize {
    std::env::var("HEQK_MUTATE_ROUNDS").ok().and_then(|v| v.parse().ok()).filter(|n| *n > 0).unwrap_or(ROUNDS)
}

/// xorshift64*: small, fixed, and good enough to pick places and values.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `n` (0 for `n` of 0).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    pub fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

/// Values that sit on the edges of what lengths and counts are compared with.
const EDGES: [u64; 20] =
    [0, 1, 2, 7, 8, 15, 16, 23, 24, 31, 32, 127, 128, 255, 256, 1024, 4096, 0xffff, 0xffff_ffff, u64::MAX];

fn edge(rng: &mut Rng, len: usize) -> u64 {
    match rng.below(4) {
        0 => len as u64,
        1 => (len as u64).wrapping_add(1),
        2 => (len as u64).wrapping_sub(1),
        _ => EDGES[rng.below(EDGES.len())],
    }
}

/// One change to `d`. `corpus` gives the parts of other messages.
fn change(rng: &mut Rng, d: &mut Vec<u8>, corpus: &[Vec<u8>]) {
    let len = d.len();
    match rng.below(12) {
        // One bit.
        0 | 1 if len > 0 => {
            let at = rng.below(len);
            d[at] ^= 1 << rng.below(8);
        }
        // One byte, to an edge or to anything.
        2 if len > 0 => {
            let at = rng.below(len);
            d[at] = if rng.below(2) == 0 { edge(rng, len) as u8 } else { rng.byte() };
        }
        // A number of 2, 4 or 8 bytes, big- or little-endian: a length, a count, an index.
        3 | 4 if len > 0 => {
            let width = [2, 4, 8][rng.below(3)].min(len);
            let at = rng.below(len - width + 1);
            let v = edge(rng, len);
            let bytes = if rng.below(2) == 0 { v.to_be_bytes() } else { v.to_le_bytes() };
            let from = if rng.below(2) == 0 { 8 - width } else { 0 };
            d[at..at + width].copy_from_slice(&bytes[from..from + width]);
        }
        // Cut short.
        5 if len > 0 => d.truncate(rng.below(len)),
        // Made longer: zeros, the last byte again, or anything.
        6 => {
            let (n, how, last) = (1 + rng.below(40), rng.below(3), d.last().copied().unwrap_or(0));
            for _ in 0..n {
                d.push(match how {
                    0 => 0,
                    1 => last,
                    _ => rng.byte(),
                });
            }
        }
        // A piece taken out.
        7 if len > 1 => {
            let at = rng.below(len);
            let n = 1 + rng.below((len - at).min(32));
            d.drain(at..at + n);
        }
        // A piece twice.
        8 if len > 0 => {
            let at = rng.below(len);
            let n = 1 + rng.below((len - at).min(32));
            let piece = d[at..at + n].to_vec();
            let to = rng.below(d.len() + 1);
            d.splice(to..to, piece);
        }
        // The start of this message and the end of another, or a piece of another laid over this one.
        9 | 10 if !corpus.is_empty() => {
            let other = &corpus[rng.below(corpus.len())];
            if other.is_empty() {
                return;
            }
            if rng.below(2) == 0 {
                d.truncate(rng.below(len + 1));
                d.extend_from_slice(&other[rng.below(other.len())..]);
            } else if len > 0 {
                let from = rng.below(other.len());
                let n = 1 + rng.below((other.len() - from).min(len).min(48));
                let at = rng.below(len - n + 1);
                d[at..at + n].copy_from_slice(&other[from..from + n]);
            }
        }
        // A run of one byte.
        _ if len > 0 => {
            let at = rng.below(len);
            let n = 1 + rng.below((len - at).min(16));
            let v = [0, 0xff, rng.byte()][rng.below(3)];
            d[at..at + n].fill(v);
        }
        _ => d.push(rng.byte()),
    }
}

/// A damaged copy of one message of `corpus`: one to four changes. One round in 64 is a message unchanged, so
/// a target also sees what it accepts, and one in 64 is plain random bytes.
pub fn mutant(rng: &mut Rng, corpus: &[Vec<u8>]) -> Vec<u8> {
    assert!(!corpus.is_empty(), "a corpus has at least one message");
    let mut d = corpus[rng.below(corpus.len())].clone();
    match rng.below(64) {
        0 => {}
        1 => {
            d = (0..rng.below(96)).map(|_| rng.byte()).collect();
        }
        _ => {
            for _ in 0..1 + rng.below(4) {
                change(rng, &mut d, corpus);
            }
        }
    }
    d
}

/// With `HEQK_MUTATE_SEEDS` set to a folder, write `corpus` there as seed files for the coverage-guided targets
/// in `os/conductor/fuzz`, so both start from the same messages: one file for each message under
/// `<folder>/<seed, hex>/`, and all of them as one sequence (each with its length before it, two bytes,
/// big-endian) under `<folder>/<seed, hex>-seq/`, for the targets that take several messages in a run.
fn seeds(seed: u64, corpus: &[Vec<u8>]) {
    let Some(folder) = std::env::var_os("HEQK_MUTATE_SEEDS") else { return };
    let one = std::path::Path::new(&folder).join(format!("{seed:08x}"));
    let all = std::path::Path::new(&folder).join(format!("{seed:08x}-seq"));
    let mut sequence = vec![];
    for dir in [&one, &all] {
        std::fs::create_dir_all(dir).expect("the seed folder can be made");
    }
    for (i, m) in corpus.iter().enumerate() {
        std::fs::write(one.join(format!("{i:03}")), m).expect("a seed can be written");
        if let Ok(len) = u16::try_from(m.len()) {
            sequence.extend_from_slice(&len.to_be_bytes());
            sequence.extend_from_slice(m);
        }
    }
    std::fs::write(all.join("all"), sequence).expect("a seed can be written");
}

/// Run `target` on [`rounds`] mutants of `corpus`. `target` returns whether it accepted the message; the
/// counts come back as (accepted, refused), so a test can say that both happened.
pub fn run(seed: u64, corpus: &[Vec<u8>], mut target: impl FnMut(&[u8]) -> bool) -> (usize, usize) {
    seeds(seed, corpus);
    let mut rng = Rng::new(seed);
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..rounds() {
        let d = mutant(&mut rng, corpus);
        if target(&d) {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    (accepted, refused)
}
