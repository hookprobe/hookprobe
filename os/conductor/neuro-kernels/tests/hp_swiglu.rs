// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `hp::swiglu` (the form the engine runs) against `hp::swiglu_reference` (the defining arithmetic): the same
//! bits for every input, on both sides of the bound where the fast form hands over to the reference.
use neuro_kernels::hp::{swiglu, swiglu_reference};

fn same(g: &[i64], u: &[i64]) {
    let (mut a, mut b) = (g.to_vec(), g.to_vec());
    assert!(swiglu(&mut a, u) && swiglu_reference(&mut b, u));
    if let Some(i) = (0..g.len()).find(|&i| a[i] != b[i]) {
        panic!("g {} u {}: fast {} reference {}", g[i], u[i], a[i], b[i]);
    }
}

#[test]
fn the_fast_form_is_the_reference_bit_for_bit() {
    let mut s = 0x243f_6a88_85a3_08d3u64;
    let mut rnd = || {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (s >> 1) as i64
    };
    // Every gate value in a dense sweep around zero (±12 in Q16 steps of 1/65536 would be 1.5 M values; a step
    // of 3 keeps the test short and still lands on every table cell and every rounding case many times).
    let sweep: Vec<i64> = (-(12 << 16)..(12 << 16)).step_by(3).collect();
    for u in [1i64, -1, 65_536, -65_536, 98_765, -43_210, (1 << 31) - 1, -((1 << 31) - 1)] {
        same(&sweep, &vec![u; sweep.len()]);
    }
    // Random values over the whole range a model produces, and wider.
    for bits in [8u32, 16, 20, 24, 28, 31] {
        let g: Vec<i64> = (0..200_000).map(|_| rnd() % (1i64 << bits) * if rnd() & 1 == 0 { 1 } else { -1 }).collect();
        let u: Vec<i64> = (0..200_000).map(|_| rnd() % (1i64 << bits) * if rnd() & 1 == 0 { 1 } else { -1 }).collect();
        same(&g, &u);
    }
    // The hand-over bound, and far beyond it (the reference's own path, saturation included).
    let edge = [0i64, 1, -1, (1 << 31) - 1, 1 << 31, (1 << 31) + 1, -((1 << 31) - 1), -(1 << 31), -(1 << 31) - 1, 1 << 40, -(1 << 40), i64::MAX, i64::MIN, i64::MIN + 1];
    let (mut g, mut u) = (vec![], vec![]);
    for a in edge {
        for b in edge {
            g.push(a);
            u.push(b);
        }
    }
    same(&g, &u);
    // A length mismatch changes nothing and says so.
    let mut one = [5i64];
    assert!(!swiglu(&mut one, &[1, 2]) && one == [5]);
}
