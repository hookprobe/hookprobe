// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The stage timing table (`neuro_lm::prof`, bench feature `prof`): its layout, and that without the feature
//! it holds nothing and measures nothing.
use neuro_lm::prof::{Lap, Prof, Stage, BYTES, NAMES, STAGES};

#[test]
fn the_table_is_laid_out_as_documented() {
    assert_eq!((STAGES, NAMES.len(), BYTES), (10, 10, 8 * 23));
    let mut p = Prof::default();
    for columns in [1usize, 1, 16] {
        let mut lap = Lap::start(&mut p, columns);
        lap.to(&mut p, Stage::Embed);
        lap.to(&mut p, Stage::Head);
    }
    let mut out = [0xffu8; BYTES];
    assert!(p.write(&mut out));
    assert!(!p.write(&mut [0u8; BYTES - 1]));
    let word = |i: usize| u64::from_le_bytes(out[8 * i..8 * i + 8].try_into().unwrap());
    if cfg!(feature = "prof") && cfg!(target_arch = "aarch64") {
        // Two passes of one column, one of several; the clock's rate is the last word.
        assert_eq!((word(0), word(11)), (2, 1));
        assert!(word(22) > 0);
        assert_eq!(p.row(false).0, 2);
    } else {
        assert!(out.iter().all(|b| *b == 0), "nothing is counted and no clock is read without the feature");
        assert_eq!(core::mem::size_of::<Prof>(), 0);
        assert_eq!(core::mem::size_of::<Lap>(), 0);
    }
    p.reset();
    assert_eq!(p.row(true), (0, [0; STAGES]));
}
