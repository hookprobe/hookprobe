// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `hp::rmsnorm` (the form the engine runs, with its 64-bit and unsigned short cuts) against
//! `hp::rmsnorm_reference` (every product in 128 bits): the same bits for every input.
use neuro_kernels::hp::{rmsnorm, rmsnorm_reference};

fn same(x: &[i64], gains: &[f32], eps: f32) {
    let g: Vec<u8> = gains.iter().flat_map(|v| v.to_bits().to_le_bytes()).collect();
    let (mut a, mut b) = (x.to_vec(), x.to_vec());
    assert!(rmsnorm(&mut a, &g, eps.to_bits()) && rmsnorm_reference(&mut b, &g, eps.to_bits()));
    if let Some(i) = (0..x.len()).find(|&i| a[i] != b[i]) {
        panic!("x {} gain {:e} eps {eps:e}: fast {} reference {}", x[i], gains[i], a[i], b[i]);
    }
}

#[test]
fn the_fast_form_is_the_reference_bit_for_bit() {
    let mut s = 0x1319_8a2e_0370_7344u64;
    let mut rnd = || {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (s >> 1) as i64
    };
    // Gains of every sign and size a file can hold, the smallest and largest finite ones included.
    let gain_set = [1.0f32, -1.0, 0.0, -0.0, 0.5, 3.75, -0.003, 1e-30, -1e30, f32::MIN_POSITIVE, f32::MAX, 1.0e-45, 123456.79, 2.0f32.powi(-17), 2.0f32.powi(40)];
    for n in [1usize, 2, 32, 128, 1024] {
        for bits in [1u32, 8, 16, 20, 29, 30, 31, 40, 47, 62] {
            for eps in [1e-6f32, 1e-5, 0.0, 1.0, 1e-20] {
                let x: Vec<i64> = (0..n).map(|_| rnd() % (1i64 << bits) * if rnd() & 1 == 0 { 1 } else { -1 }).collect();
                let gains: Vec<f32> = (0..n).map(|_| gain_set[(rnd() as usize) % gain_set.len()] * (1.0 + (rnd() % 1000) as f32 / 4096.0)).collect();
                same(&x, &gains, eps);
            }
        }
    }
    // Vectors that mix the two paths (one large value among small ones), all zero, and the extremes.
    let mut x: Vec<i64> = (0..64).map(|i| (i - 32) * 4097).collect();
    x[5] = 1 << 45;
    x[6] = -(1 << 30);
    x[7] = (1 << 30) - 1;
    same(&x, &vec![1.5; 64], 1e-6);
    same(&[0; 16], &[2.0; 16], 1e-6);
    same(&[i64::MAX, i64::MIN, i64::MIN + 1, 1, -1, 0, 1 << 30, -(1 << 30)], &[1.0, -1.0, f32::MAX, 1e-30, -1e30, 7.0, 0.25, -0.25], 1e-6);
    // A length mismatch changes nothing and says so.
    let mut one = [5i64];
    assert!(!rmsnorm(&mut one, &[0; 8], 0) && one == [5]);
}
