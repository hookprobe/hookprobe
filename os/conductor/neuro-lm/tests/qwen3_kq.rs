// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Qwen3 on `Q4_K` and `Q6_K` weights (the types of a `Q4_K_M` file), on the scalar reference kernels:
//! - a whole model with the type mix of a real `Q4_K_M` file against an f64 model that decodes the SAME bytes
//!   and keeps every activation in f64;
//! - a batch and a pruned head give exactly the numbers of one-token passes;
//! - admission refuses a matrix whose bytes, shape, scales or exponent are not what it says.
//!
//! The decoding of the two layouts is checked against llama.cpp's decoder in `neuro-kernels/tests/kq.rs`.
use neuro_build as build;
use neuro_kernels::kq::{self, Kq, KB};
use neuro_kernels::Simd;
use neuro_lm::qwen3::*;
use neuro_lm::Dims;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn normal(&mut self) -> f64 {
        let (u, v) = (self.unit().max(1e-12), self.unit());
        (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
    }
}

const Q16: f64 = 65536.0;

fn half(x: f64) -> (u16, f64) {
    let b = build::to_half(x);
    (b, build::from_half(b))
}

/// A simple `Q6_K` quantiser (not llama.cpp's search; any valid block will do): 16 sub-blocks of 16 weights.
fn quant_q6k(w: &[f64]) -> Vec<u8> {
    let mut out = vec![];
    for sb in w.chunks(KB) {
        let s: Vec<f64> = sb.chunks(16).map(|c| c.iter().fold(0f64, |m, v| m.max(v.abs())) / 31.0).collect();
        let (dbits, d) = half(s.iter().cloned().fold(0.0, f64::max) / 127.0);
        let sc: Vec<i8> = s.iter().map(|&v| if d > 0.0 { (v / d).round().clamp(1.0, 127.0) as i8 } else { 0 }).collect();
        let q: Vec<u8> = sb.iter().enumerate().map(|(i, &v)| {
            let step = d * f64::from(sc[i / 16]);
            (if step > 0.0 { (v / step).round().clamp(-32.0, 31.0) } else { 0.0 } + 32.0) as u8
        }).collect();
        let (mut ql, mut qh) = ([0u8; 128], [0u8; 64]);
        for (i, &v) in q.iter().enumerate() {
            // Value i: group of 32 g, part = g % 4 within its half of the super-block.
            let (g, j) = (i / 32, i % 32);
            let (hf, part) = (g / 4, g % 4);
            ql[64 * hf + 32 * (part % 2) + j] |= (v & 0x0f) << if part >= 2 { 4 } else { 0 };
            qh[32 * hf + j] |= (v >> 4) << (2 * part);
        }
        out.extend_from_slice(&ql);
        out.extend_from_slice(&qh);
        out.extend(sc.iter().map(|&v| v as u8));
        out.extend_from_slice(&dbits.to_le_bytes());
    }
    out
}

/// A simple `Q4_K` quantiser: 8 sub-blocks of 32 weights, `w = d·sc·q − dmin·m`.
fn quant_q4k(w: &[f64]) -> Vec<u8> {
    let mut out = vec![];
    for sb in w.chunks(KB) {
        let lo: Vec<f64> = sb.chunks(32).map(|c| c.iter().fold(0f64, |m, &v| m.min(v))).collect();
        let hi: Vec<f64> = sb.chunks(32).map(|c| c.iter().fold(0f64, |m, &v| m.max(v))).collect();
        let (mbits, dmin) = half(lo.iter().fold(0f64, |m, &v| m.max(-v)) / 63.0);
        let (dbits, d) = half(lo.iter().zip(&hi).fold(0f64, |m, (l, h)| m.max((h - l) / 15.0)) / 63.0);
        let m: Vec<u8> = lo.iter().map(|&v| if dmin > 0.0 { (-v / dmin).round().clamp(0.0, 63.0) as u8 } else { 0 }).collect();
        let sc: Vec<u8> = lo.iter().zip(&hi).map(|(l, h)| if d > 0.0 { ((h - l) / 15.0 / d).round().clamp(1.0, 63.0) as u8 } else { 0 }).collect();
        let mut scales = [0u8; 12];
        for j in 0..4 {
            scales[j] = sc[j] | ((sc[j + 4] >> 4) << 6);
            scales[j + 4] = m[j] | ((m[j + 4] >> 4) << 6);
            scales[j + 8] = (sc[j + 4] & 0x0f) | ((m[j + 4] & 0x0f) << 4);
        }
        let mut qs = [0u8; 128];
        for (i, &v) in sb.iter().enumerate() {
            let j = i / 32;
            let step = d * f64::from(sc[j]);
            let q = if step > 0.0 { ((v + dmin * f64::from(m[j])) / step).round().clamp(0.0, 15.0) as u8 } else { 0 };
            qs[32 * (j / 2) + i % 32] |= q << if j % 2 == 1 { 4 } else { 0 };
        }
        out.extend_from_slice(&dbits.to_le_bytes());
        out.extend_from_slice(&mbits.to_le_bytes());
        out.extend_from_slice(&scales);
        out.extend_from_slice(&qs);
    }
    out
}

fn quant(kind: Kq, w: &[f64]) -> Vec<u8> {
    match kind {
        Kq::Q4K => quant_q4k(w),
        Kq::Q6K => quant_q6k(w),
    }
}

/// The weights the bytes hold, exactly: a binary16 scale has at most 24 fraction bits, so 24 fraction bits
/// lose nothing.
fn dequant(kind: Kq, w: &[u8], cols: usize) -> Vec<f64> {
    let mut row = vec![0i64; cols];
    w.chunks(kind.row_bytes(cols)).flat_map(|r| {
        assert!(kq::dequant_row(kind, r, 24, &mut row));
        row.iter().map(|&v| v as f64 / (1u64 << 24) as f64).collect::<Vec<_>>()
    }).collect()
}

fn singles(v: &[f64]) -> Vec<u8> {
    v.iter().flat_map(|&x| (x as f32).to_bits().to_le_bytes()).collect()
}

fn single_vals(b: &[u8]) -> Vec<f64> {
    b.chunks(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]) as f64).collect()
}

const D: Dims = Dims { vocab: 320, d_model: 256, n_layers: 3, n_heads: 4, n_kv_heads: 2, head_dim: 64, ffn: 512, max_ctx: 32 };
const THETA: f64 = 1e6;

/// One matrix: its type, shape and bytes.
struct M {
    kind: Kq,
    rows: usize,
    cols: usize,
    w: Vec<u8>,
}

impl M {
    fn mat(&self) -> Mat<'_> {
        Mat::kquant(self.kind, self.rows, self.cols, &self.w)
    }
    fn f64s(&self) -> Vec<f64> {
        dequant(self.kind, &self.w, self.cols)
    }
}

struct Bytes {
    /// Per layer: attn_q, attn_k, attn_v, attn_output, ffn_gate, ffn_up, ffn_down.
    mats: Vec<[M; 7]>,
    /// Per layer: attn_norm, q_norm, k_norm, ffn_norm.
    norms: Vec<[Vec<u8>; 4]>,
    embed: M,
    final_norm: Vec<u8>,
}

/// The type mix of a `Q4_K_M` file: the embedding and, in some blocks, attn_v and ffn_down are `Q6_K`;
/// every other matrix is `Q4_K`.
fn build_model(seed: u64) -> Bytes {
    let mut r = Rng(seed);
    let (dm, qd, kvd) = (D.d_model, D.n_heads * D.head_dim, D.n_kv_heads * D.head_dim);
    let mut mat = |kind: Kq, rows: usize, cols: usize| M { kind, rows, cols, w: quant(kind, &(0..rows * cols).map(|_| r.normal() / (cols as f64).sqrt()).collect::<Vec<_>>()) };
    let mats: Vec<[M; 7]> = (0..D.n_layers).map(|l| {
        let six = if l != 1 { Kq::Q6K } else { Kq::Q4K };
        [mat(Kq::Q4K, qd, dm), mat(Kq::Q4K, kvd, dm), mat(six, kvd, dm), mat(Kq::Q4K, dm, qd), mat(Kq::Q4K, D.ffn, dm), mat(Kq::Q4K, D.ffn, dm), mat(six, dm, D.ffn)]
    }).collect();
    let mut r2 = Rng(seed ^ 0x55);
    let mut gains = |n: usize| singles(&(0..n).map(|_| 1.0 + 0.2 * r2.normal()).collect::<Vec<_>>());
    let norms = (0..D.n_layers).map(|_| [gains(dm), gains(D.head_dim), gains(D.head_dim), gains(dm)]).collect();
    let final_norm = gains(dm);
    // Embedding with two outlier channels (massive activations, as in real models).
    let emb: Vec<f64> = (0..D.vocab * dm).map(|i| r2.normal() * if i % dm == 5 { 40.0 } else if i % dm == 77 { -15.0 } else { 0.5 }).collect();
    Bytes { mats, norms, embed: M { kind: Kq::Q6K, rows: D.vocab, cols: dm, w: quant(Kq::Q6K, &emb) }, final_norm }
}

fn layers(b: &Bytes) -> Vec<Layer<'_>> {
    b.mats.iter().zip(&b.norms).map(|(m, n)| Layer { attn_norm: &n[0], wq: m[0].mat(), wk: m[1].mat(), wv: m[2].mat(), wo: m[3].mat(), q_norm: &n[1], k_norm: &n[2], ffn_norm: &n[3], w_gate: m[4].mat(), w_up: m[5].mat(), w_down: m[6].mat() }).collect()
}

fn model<'a>(b: &'a Bytes, layers: &'a [Layer<'a>], rope: &'a [(i32, i32)]) -> Model<'a> {
    Model { dims: D, embed: b.embed.mat(), layers, final_norm: &b.final_norm, head: None, rope, eps: 1e-6f32.to_bits(), kq_scale: (1.0f32 / (D.head_dim as f32).sqrt()).to_bits(), mate: None, coarse: false }
}

/// The f64 runtime: the same decoded weights, every activation in f64.
struct RefModel {
    mats: Vec<[Vec<f64>; 7]>,
    norms: Vec<[Vec<f64>; 4]>,
    embed: Vec<f64>,
    final_norm: Vec<f64>,
    kc: Vec<Vec<Vec<f64>>>,
    vc: Vec<Vec<Vec<f64>>>,
}

impl RefModel {
    fn new(b: &Bytes) -> Self {
        RefModel {
            mats: b.mats.iter().map(|m| core::array::from_fn(|i| m[i].f64s())).collect(),
            norms: b.norms.iter().map(|n| core::array::from_fn(|i| single_vals(&n[i]))).collect(),
            embed: b.embed.f64s(),
            final_norm: single_vals(&b.final_norm),
            kc: vec![vec![]; D.n_layers],
            vc: vec![vec![]; D.n_layers],
        }
    }
    fn step(&mut self, tok: usize, pos: usize) -> Vec<f64> {
        let (dm, hd) = (D.d_model, D.head_dim);
        let eps = 1e-6f32 as f64;
        let norm = |x: &[f64], g: &[f64]| {
            let rms = (x.iter().map(|v| v * v).sum::<f64>() / x.len() as f64 + eps).sqrt();
            x.iter().zip(g).map(|(v, g)| v / rms * g).collect::<Vec<f64>>()
        };
        let mv = |w: &[f64], x: &[f64]| w.chunks(x.len()).map(|r| r.iter().zip(x).map(|(a, b)| a * b).sum()).collect::<Vec<f64>>();
        let rope = |x: &mut [f64]| {
            let h = x.len() / 2;
            for i in 0..h {
                let th = pos as f64 * THETA.powf(-2.0 * i as f64 / hd as f64);
                let (a, b) = (x[i], x[i + h]);
                x[i] = a * th.cos() - b * th.sin();
                x[i + h] = a * th.sin() + b * th.cos();
            }
        };
        let mut h: Vec<f64> = self.embed[tok * dm..(tok + 1) * dm].to_vec();
        for li in 0..D.n_layers {
            let (m, n) = (&self.mats[li], &self.norms[li]);
            let x = norm(&h, &n[0]);
            let (mut q, mut k, v) = (mv(&m[0], &x), mv(&m[1], &x), mv(&m[2], &x));
            for qh in q.chunks_mut(hd) {
                let t = norm(qh, &n[1]);
                qh.copy_from_slice(&t);
                rope(qh);
            }
            for kh in k.chunks_mut(hd) {
                let t = norm(kh, &n[2]);
                kh.copy_from_slice(&t);
                rope(kh);
            }
            self.kc[li].push(k);
            self.vc[li].push(v);
            let mut att = vec![0.0; D.n_heads * hd];
            let group = D.n_heads / D.n_kv_heads;
            for hh in 0..D.n_heads {
                let g = hh / group;
                let qh = &q[hh * hd..(hh + 1) * hd];
                let s: Vec<f64> = (0..=pos).map(|j| (0..hd).map(|c| qh[c] * self.kc[li][j][g * hd + c]).sum::<f64>() / (hd as f64).sqrt()).collect();
                let mx = s.iter().cloned().fold(f64::MIN, f64::max);
                let z: f64 = s.iter().map(|v| (v - mx).exp()).sum();
                for c in 0..hd {
                    att[hh * hd + c] = (0..=pos).map(|j| (s[j] - mx).exp() / z * self.vc[li][j][g * hd + c]).sum();
                }
            }
            for (a, b) in h.iter_mut().zip(mv(&m[3], &att)) {
                *a += b;
            }
            let x = norm(&h, &n[3]);
            let (g, u) = (mv(&m[4], &x), mv(&m[5], &x));
            let act: Vec<f64> = g.iter().zip(&u).map(|(a, b)| a / (1.0 + (-a).exp()) * b).collect();
            for (a, b) in h.iter_mut().zip(mv(&m[6], &act)) {
                *a += b;
            }
        }
        let x = norm(&h, &self.final_norm);
        mv(&self.embed, &x)
    }
}

fn argmax(v: &[f64]) -> usize {
    v.iter().enumerate().fold((0, f64::MIN), |b, (i, &x)| if x > b.1 { (i, x) } else { b }).0
}

/// Memory for one session of batch `n`.
struct Mem {
    vals: Vec<i16>,
    shifts: Vec<u8>,
    a: Vec<i64>,
    b: Vec<i8>,
    c: Vec<(i32, i32)>,
    e: Vec<i32>,
}

impl Mem {
    fn new(n: usize) -> Self {
        let (kvn, kvs) = D.kv_len();
        let (a, b, c, e) = Work::lens(&D, n);
        Mem { vals: vec![0; kvn], shifts: vec![0; kvs], a: vec![0; a], b: vec![0; b], c: vec![(0, 0); c], e: vec![0; e] }
    }
    fn split(&mut self, n: usize) -> (Kv<'_>, Work<'_>) {
        (Kv { vals: &mut self.vals, shifts: &mut self.shifts }, Work::new(&D, n, &mut self.a, &mut self.b, &mut self.c, &mut self.e).unwrap())
    }
}

#[test]
fn the_quantisers_of_this_test_write_blocks_that_decode_to_the_weights() {
    // The test's own quantisers must place every field where the decoder reads it, or the model test below
    // would compare two readings of noise. Each weight comes back within one step of its sub-block.
    let mut r = Rng(9);
    for kind in [Kq::Q4K, Kq::Q6K] {
        let w: Vec<f64> = (0..4 * KB).map(|i| r.normal() * if i / 32 % 3 == 0 { 0.02 } else { 0.5 }).collect();
        let back = dequant(kind, &quant(kind, &w), 4 * KB);
        let (levels, per) = if kind == Kq::Q4K { (15.0, 32) } else { (31.0, 16) };
        for (i, (a, b)) in w.iter().zip(&back).enumerate() {
            // One step of the coarsest sub-block of the super-block bounds every sub-block's step.
            let sb = &w[i / KB * KB..(i / KB + 1) * KB];
            let step = sb.chunks(per).map(|c| c.iter().fold(0f64, |m, v| m.max(v.abs()))).fold(0.0, f64::max) * 2.0 / levels;
            assert!((a - b).abs() <= step, "{kind:?} weight {i}: {a} came back as {b} (step {step})");
        }
        let err = w.iter().zip(&back).map(|(a, b)| (a - b) * (a - b)).sum::<f64>().sqrt() / w.iter().map(|a| a * a).sum::<f64>().sqrt();
        println!("{kind:?}: relative error of the test quantiser {err:.3}");
        assert!(err < if kind == Kq::Q4K { 0.12 } else { 0.04 }, "{kind:?} relative error {err}");
    }
}

#[test]
fn qwen3_on_k_quant_weights_tracks_the_f64_runtime_on_the_same_weights() {
    let (mut cos_sum, mut cos_min, mut agree, mut steps, mut near) = (0f64, 1f64, 0usize, 0usize, 0usize);
    let rope = build::rope_neox_table(D.max_ctx, D.head_dim, THETA);
    for seed in [3u64, 41, 977] {
        let b = build_model(seed);
        let ls = layers(&b);
        let m = model(&b, &ls, &rope);
        m.check().unwrap();
        let mut mem = Mem::new(1);
        let (mut kv, mut work) = mem.split(1);
        let mut reference = RefModel::new(&b);
        let mut tok = (seed as usize * 7) % D.vocab;
        for pos in 0..D.max_ctx {
            let got = m.step(Simd::SCALAR, tok, pos, &mut kv, &mut work).unwrap();
            let want = reference.step(tok, pos);
            let gl: Vec<f64> = work.logits.iter().map(|&v| v as f64 / Q16).collect();
            let dot: f64 = gl.iter().zip(&want).map(|(a, b)| a * b).sum();
            let cos = dot / (gl.iter().map(|v| v * v).sum::<f64>().sqrt() * want.iter().map(|v| v * v).sum::<f64>().sqrt());
            cos_sum += cos;
            cos_min = cos_min.min(cos);
            let wbest = argmax(&want);
            if got == wbest {
                agree += 1;
            } else {
                let mut s = want.clone();
                s.sort_by(|a, b| b.partial_cmp(a).unwrap());
                assert!(s[0] - s[1] < 0.05, "greedy token differs with a clear f64 margin {}", s[0] - s[1]);
                near += 1;
            }
            steps += 1;
            tok = wbest;
        }
    }
    let mean = cos_sum / steps as f64;
    println!("qwen3 on Q4_K + Q6_K vs f64 runtime (same weights): {steps} steps, logit 1-cosine mean {:.1e} worst {:.1e}, greedy agreement {agree}/{steps} ({near} near-ties)", 1.0 - mean, 1.0 - cos_min);
    assert!(mean > 0.9999 && cos_min > 0.999, "cosine mean {mean} min {cos_min}");
    assert!(agree * 100 >= steps * 97);
}

#[test]
fn a_batch_and_a_pruned_head_give_the_numbers_of_one_token_passes() {
    let rope = build::rope_neox_table(D.max_ctx, D.head_dim, THETA);
    let b = build_model(17);
    let ls = layers(&b);
    let m = model(&b, &ls, &rope);
    m.check().unwrap();
    let toks: Vec<usize> = (0..11).map(|i| (i * 53 + 7) % D.vocab).collect();
    // One token at a time.
    let mut one = Mem::new(1);
    let (mut kv1, mut w1) = one.split(1);
    let mut singles: Vec<Vec<i64>> = vec![];
    for (pos, &t) in toks.iter().enumerate() {
        m.forward(Simd::SCALAR, &[t], pos, &mut kv1, &mut w1, Head::All).unwrap();
        singles.push(w1.logits_of(0, D.vocab).to_vec());
    }
    // The same tokens in batches of 4, 4 and 3.
    let mut four = Mem::new(4);
    let (mut kv4, mut w4) = four.split(4);
    for (c, chunk) in toks.chunks(4).enumerate() {
        m.forward(Simd::SCALAR, chunk, 4 * c, &mut kv4, &mut w4, Head::All).unwrap();
        for j in 0..chunk.len() {
            assert_eq!(w4.logits_of(j, D.vocab), &singles[4 * c + j][..], "batch column {j} of chunk {c}");
        }
    }
    assert!(kv4.vals == kv1.vals && kv4.shifts == kv1.shifts, "the caches differ");
    // A pruned head at the last position: the listed rows equal the full head's, the others are not computed.
    let list: Vec<u32> = vec![0, 3, 77, 200, 319];
    let last = toks.len() - 1;
    m.forward(Simd::SCALAR, &[toks[last]], last, &mut kv1, &mut w1, Head::Rows(&list)).unwrap();
    for (r, &v) in w1.logits_of(0, D.vocab).iter().enumerate() {
        assert_eq!(v, if list.contains(&(r as u32)) { singles[last][r] } else { i64::MIN }, "pruned head row {r}");
    }
    // A list that is not ascending, or names a row the head does not have, is refused.
    for bad in [&[5u32, 5][..], &[9, 2], &[320]] {
        assert!(m.forward(Simd::SCALAR, &[toks[last]], last, &mut kv1, &mut w1, Head::Rows(bad)).is_err());
    }
}

#[test]
fn admission_refuses_a_k_quant_matrix_that_is_not_what_it_says() {
    let rope = build::rope_neox_table(D.max_ctx, D.head_dim, THETA);
    let b = build_model(5);
    let ls = layers(&b);
    let good = model(&b, &ls, &rope);
    good.check().unwrap();
    let e = good.embed;
    // One byte short; the other type's reading of the same bytes; the wrong exponent; a Q8_0 claim.
    assert!(Model { embed: Mat { w: &e.w[..e.w.len() - 1], ..e }, ..good }.check().is_err());
    assert!(Model { embed: Mat { kq: Some(Kq::Q4K), ..e }, ..good }.check().is_err());
    assert!(Model { embed: Mat { wexp: e.wexp + 1, ..e }, ..good }.check().is_err());
    assert!(Model { embed: Mat { wexp: e.wexp - 1, ..e }, ..good }.check().is_err());
    assert!(Model { embed: Mat { kq: None, ..e }, ..good }.check().is_err());
    assert!(Model { embed: Mat { packed: true, ..e }, ..good }.check().is_err());
    // An infinite scale, in either type (Q6_K: d at byte 208; Q4_K: d at 0, dmin at 2).
    let mut inf = b.embed.w.clone();
    inf[208..210].copy_from_slice(&0x7c00u16.to_le_bytes());
    assert!(Model { embed: Mat::kquant(Kq::Q6K, D.vocab, D.d_model, &inf), ..good }.check().is_err());
    for at in [0usize, 2] {
        let mut w = b.mats[0][0].w.clone();
        w[at..at + 2].copy_from_slice(&0xfc00u16.to_le_bytes());
        let mut bad = ls.clone();
        bad[0].wq = Mat::kquant(Kq::Q4K, bad[0].wq.rows, bad[0].wq.cols, &w);
        assert!(Model { layers: &bad, ..good }.check().is_err(), "Q4_K scale at byte {at}");
    }
    // A width that is a multiple of 32 but not of 256 has no K-quant rows.
    let narrow = Mat::kquant(Kq::Q4K, 2, 32, &[0u8; 36]);
    assert!(Model { embed: narrow, ..good }.check().is_err());
    // Packing needs exactly the packed size, and a packed matrix does not pack again.
    assert!(e.pack_into(&mut vec![0u8; e.packed_bytes() + 16]).is_none());
    let mut buf = vec![0u8; e.packed_bytes()];
    let p = e.pack_into(&mut buf).unwrap();
    assert!(p.pack_into(&mut vec![0u8; p.packed_bytes()]).is_none());
    assert!(Model { embed: p, ..good }.check().is_ok());
    // A packed matrix read as the other type, with the wrong exponent, or with a record pack cannot write.
    assert!(Model { embed: Mat { kq: Some(Kq::Q4K), ..p }, ..good }.check().is_err());
    assert!(Model { embed: Mat { wexp: p.wexp + 1, ..p }, ..good }.check().is_err());
    assert!(Model { embed: Mat { packed: false, ..p }, ..good }.check().is_err());
    let mut bad = p.w.to_vec();
    bad[0..2].copy_from_slice(&4000i16.to_le_bytes());
    assert!(Model { embed: Mat::kquant_packed(Kq::Q6K, D.vocab, D.d_model, &bad), ..good }.check().is_err());
}

#[test]
fn neon_gives_the_scalar_logits_and_cache_exactly() {
    #[allow(unused_mut)]
    let mut sets: Vec<Simd> = vec![];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: every AArch64 host has NEON, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon() });
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the host has NEON and DotProd, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon_dot() });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the host has AVX2, and its OS enables the registers (the macro checks both).
        sets.push(unsafe { Simd::avx2() });
    }
    let rope = build::rope_neox_table(D.max_ctx, D.head_dim, THETA);
    let b = build_model(23);
    let ls = layers(&b);
    let m = model(&b, &ls, &rope);
    let toks: Vec<usize> = (0..10).map(|i| (i * 97 + 3) % D.vocab).collect();
    for neon in sets {
        let (mut ms, mut mn) = (Mem::new(4), Mem::new(4));
        let ((mut kvs, mut ws), (mut kvn, mut wn)) = (ms.split(4), mn.split(4));
        for (c, chunk) in toks.chunks(4).enumerate() {
            m.forward(Simd::SCALAR, chunk, 4 * c, &mut kvs, &mut ws, Head::All).unwrap();
            m.forward(neon, chunk, 4 * c, &mut kvn, &mut wn, Head::All).unwrap();
            assert!(ws.logits == wn.logits, "logits differ in chunk {c}");
        }
        assert!(kvs.vals == kvn.vals && kvs.shifts == kvn.shifts, "the caches differ");
        let list: Vec<u32> = vec![1, 2, 150, 318];
        let pos = toks.len();
        m.forward(Simd::SCALAR, &[5], pos, &mut kvs, &mut ws, Head::Rows(&list)).unwrap();
        m.forward(neon, &[5], pos, &mut kvn, &mut wn, Head::Rows(&list)).unwrap();
        assert!(ws.logits_of(0, D.vocab) == wn.logits_of(0, D.vocab), "pruned-head logits differ");
    }
}

#[test]
fn the_packed_model_gives_the_gguf_models_logits_and_cache_exactly() {
    #[allow(unused_mut)]
    let mut sets = vec![Simd::SCALAR];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: every AArch64 host has NEON, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon() });
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the host has NEON and DotProd, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon_dot() });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the host has AVX2, and its OS enables the registers (the macro checks both).
        sets.push(unsafe { Simd::avx2() });
    }
    let rope = build::rope_neox_table(D.max_ctx, D.head_dim, THETA);
    let b = build_model(29);
    let ls = layers(&b);
    let m = model(&b, &ls, &rope);
    // Pack every matrix (the load-time step); each row unpacks to its exact bytes.
    let pk = |x: &Mat| -> Mat<'static> {
        let buf: &'static mut [u8] = vec![0u8; x.packed_bytes()].leak();
        let p = x.pack_into(buf).unwrap();
        let kind = x.kq.unwrap();
        let mut row = vec![0u8; kind.row_bytes(x.cols)];
        for r in 0..x.rows {
            assert!(neuro_kernels::kqp::unpack_row(kind, p.w, x.rows, x.cols, r, &mut row));
            assert_eq!(&row[..], &x.w[r * row.len()..(r + 1) * row.len()]);
        }
        p
    };
    let pls: Vec<Layer> = ls.iter().map(|l| Layer { wq: pk(&l.wq), wk: pk(&l.wk), wv: pk(&l.wv), wo: pk(&l.wo), w_gate: pk(&l.w_gate), w_up: pk(&l.w_up), w_down: pk(&l.w_down), ..*l }).collect();
    let pm = Model { embed: pk(&m.embed), layers: &pls, ..m };
    pm.check().unwrap();
    let toks: Vec<usize> = (0..10).map(|i| (i * 61 + 11) % D.vocab).collect();
    let list: Vec<u32> = vec![0, 1, 2, 3, 4, 77, 78, 316, 319];
    // The GGUF-layout model on the scalar reference is what every other combination must equal.
    for simd in sets {
        let (mut mem, mut refmem) = (Mem::new(4), Mem::new(4));
        let ((mut kv, mut w), (mut kvr, mut wr)) = (mem.split(4), refmem.split(4));
        for (c, chunk) in toks.chunks(4).enumerate() {
            m.forward(Simd::SCALAR, chunk, 4 * c, &mut kvr, &mut wr, Head::All).unwrap();
            pm.forward(simd, chunk, 4 * c, &mut kv, &mut w, Head::All).unwrap();
            assert!(wr.logits == w.logits, "{}: logits differ in chunk {c}", simd.name());
        }
        assert!(kvr.vals == kv.vals && kvr.shifts == kv.shifts, "{}: the caches differ", simd.name());
        m.forward(Simd::SCALAR, &[9], toks.len(), &mut kvr, &mut wr, Head::Rows(&list)).unwrap();
        pm.forward(simd, &[9], toks.len(), &mut kv, &mut w, Head::Rows(&list)).unwrap();
        assert!(wr.logits_of(0, D.vocab) == w.logits_of(0, D.vocab), "{}: pruned-head logits differ", simd.name());

        // Two cores on the packed model: no helper, a helper all the time, a helper that comes and goes.
        // The logits and the cache are those of the reference every time.
        let mate = neuro_kernels::pair::Mate::new();
        let two = Model { mate: Some(&mate), ..pm };
        for helper in ["none", "steady", "in bursts", "two"] {
            let stop = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|sc| {
                match helper {
                    "steady" => drop(sc.spawn(|| mate.serve(|| stop.load(std::sync::atomic::Ordering::Acquire)))),
                    "two" => {
                        for _ in 0..2 {
                            sc.spawn(|| mate.serve(|| stop.load(std::sync::atomic::Ordering::Acquire)));
                        }
                        while mate.helpers() < 2 {
                            std::thread::yield_now();
                        }
                    }
                    "in bursts" => drop(sc.spawn(|| {
                        while !stop.load(std::sync::atomic::Ordering::Acquire) {
                            let mut left = 50;
                            mate.serve(|| {
                                left -= 1;
                                left == 0
                            });
                            std::thread::yield_now();
                        }
                    })),
                    _ => {}
                }
                let before = mate.helped();
                // Repeat until the helper has taken part (a helper thread may start late); every repeat is checked.
                for round in 0..200 {
                    // With two helpers, every other round under the device's cap on single-column work: the
                    // matrix products of one column then take two parts and its attention still three.
                    mate.set_lone_parts(if helper == "two" && round % 2 == 1 { 2 } else { 0 });
                    let mut mem2 = Mem::new(4);
                    let (mut kv2, mut w2) = mem2.split(4);
                    let mut memr = Mem::new(4);
                    let (mut kvq, mut wq) = memr.split(4);
                    for (c, chunk) in toks.chunks(4).enumerate() {
                        m.forward(Simd::SCALAR, chunk, 4 * c, &mut kvq, &mut wq, Head::All).unwrap();
                        two.forward(simd, chunk, 4 * c, &mut kv2, &mut w2, Head::All).unwrap();
                        assert!(wq.logits == w2.logits, "{} two cores ({helper}): logits differ in chunk {c}", simd.name());
                    }
                    assert!(kvq.vals == kv2.vals && kvq.shifts == kv2.shifts, "{} two cores ({helper}): the caches differ", simd.name());
                    // One column at a time (the answer phase): the heads are shared instead of the columns.
                    for (i, t) in [9usize, 200, 31].into_iter().enumerate() {
                        m.forward(Simd::SCALAR, &[t], toks.len() + i, &mut kvq, &mut wq, Head::All).unwrap();
                        two.forward(simd, &[t], toks.len() + i, &mut kv2, &mut w2, Head::All).unwrap();
                        assert!(wq.logits_of(0, D.vocab) == w2.logits_of(0, D.vocab), "{} two cores ({helper}): one-column logits differ at {i}", simd.name());
                    }
                    assert!(kvq.vals == kv2.vals && kvq.shifts == kv2.shifts, "{} two cores ({helper}): the caches differ after single columns", simd.name());
                    if helper == "none" || (mate.helped() > before && round >= 2) {
                        break;
                    }
                }
                mate.set_lone_parts(0);
                stop.store(true, std::sync::atomic::Ordering::Release);
                if helper == "none" {
                    assert_eq!(mate.helped(), before);
                } else {
                    assert!(mate.helped() > before, "{} two cores ({helper}): the helper never took a piece", simd.name());
                }
            });
        }
        println!("{}: two cores gave the reference; the helper ran {} matrix halves", simd.name(), mate.helped());
    }
}

/// The cheaper product (`Model::coarse`, `neuro_kernels::kqf`): one answer whatever computes it (scalar or NEON,
/// one token at a time or in batches, one core or three, full head or listed rows), a different answer from
/// the exact product's and near it, and refused for a model that is not in the packed layout.
#[test]
fn the_cheaper_product_gives_one_answer_however_it_is_computed_and_stays_near_the_exact_one() {
    #[allow(unused_mut)]
    let mut sets = vec![Simd::SCALAR];
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: every AArch64 host has NEON, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon() });
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if std::arch::is_aarch64_feature_detected!("dotprod") {
        // SAFETY: the host has NEON and DotProd, and FP/SIMD is on in a hosted process.
        sets.push(unsafe { Simd::neon_dot() });
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the host has AVX2, and its OS enables the registers (the macro checks both).
        sets.push(unsafe { Simd::avx2() });
    }
    let rope = build::rope_neox_table(D.max_ctx, D.head_dim, THETA);
    let b = build_model(41);
    let ls = layers(&b);
    let m = model(&b, &ls, &rope);
    let pk = |x: &Mat| -> Mat<'static> { x.pack_into(vec![0u8; x.packed_bytes()].leak()).unwrap() };
    let pls: Vec<Layer> = ls.iter().map(|l| Layer { wq: pk(&l.wq), wk: pk(&l.wk), wv: pk(&l.wv), wo: pk(&l.wo), w_gate: pk(&l.w_gate), w_up: pk(&l.w_up), w_down: pk(&l.w_down), ..*l }).collect();
    let pm = Model { embed: pk(&m.embed), layers: &pls, ..m };
    let coarse = Model { coarse: true, ..pm };
    coarse.check().unwrap();
    let toks: Vec<usize> = (0..11).map(|i| (i * 53 + 7) % D.vocab).collect();
    // The definition: the scalar kernels, one token at a time.
    let mut one = Mem::new(1);
    let (mut kv1, mut w1) = one.split(1);
    let mut singles: Vec<Vec<i64>> = vec![];
    for (pos, &t) in toks.iter().enumerate() {
        coarse.forward(Simd::SCALAR, &[t], pos, &mut kv1, &mut w1, Head::All).unwrap();
        singles.push(w1.logits_of(0, D.vocab).to_vec());
    }
    let (ref_vals, ref_shifts) = (kv1.vals.to_vec(), kv1.shifts.to_vec());
    // Near the exact product, and not it.
    let mut ex = Mem::new(1);
    let (mut kve, mut we) = ex.split(1);
    let (mut same_top, mut differ, mut err, mut spread) = (0usize, 0usize, 0f64, 0f64);
    for (pos, &t) in toks.iter().enumerate() {
        pm.forward(Simd::SCALAR, &[t], pos, &mut kve, &mut we, Head::All).unwrap();
        let (e, c) = (we.logits_of(0, D.vocab), &singles[pos]);
        let top = |v: &[i64]| v.iter().enumerate().max_by_key(|p| *p.1).map(|p| p.0);
        same_top += usize::from(top(e) == top(c));
        differ += usize::from(e != &c[..]);
        let mean = e.iter().map(|&v| v as f64).sum::<f64>() / e.len() as f64;
        spread += (e.iter().map(|&v| (v as f64 - mean).powi(2)).sum::<f64>() / e.len() as f64).sqrt();
        err += e.iter().zip(c).map(|(&a, &b)| (a as f64 - b as f64).abs()).sum::<f64>() / e.len() as f64;
    }
    println!("against the exact product over {} positions: same top token at {same_top}, logits differ at {differ}, mean |difference| {:.4} of the logits' spread", toks.len(), err / spread);
    assert_eq!(differ, toks.len(), "the cheaper product is a different computation: its logits are not the exact product's");
    assert!(err / spread < 0.05, "the cheaper product is far from the exact one: {:.4} of the spread", err / spread);
    assert!(same_top + 2 >= toks.len(), "the top token changed at {} of {} positions", toks.len() - same_top, toks.len());
    let list: Vec<u32> = vec![0, 3, 77, 200, 319];
    let last = toks.len() - 1;
    for simd in sets {
        // Batches of 4, 4 and 3.
        let mut four = Mem::new(4);
        let (mut kv4, mut w4) = four.split(4);
        for (c, chunk) in toks.chunks(4).enumerate() {
            coarse.forward(simd, chunk, 4 * c, &mut kv4, &mut w4, Head::All).unwrap();
            for j in 0..chunk.len() {
                assert!(w4.logits_of(j, D.vocab) == &singles[4 * c + j][..], "{}: batch column {j} of chunk {c}", simd.name());
            }
        }
        assert!(kv4.vals == ref_vals && kv4.shifts == ref_shifts, "{}: the caches differ", simd.name());
        // Listed rows at the last position.
        coarse.forward(simd, &[toks[last]], last, &mut kv4, &mut w4, Head::Rows(&list)).unwrap();
        for (r, &v) in w4.logits_of(0, D.vocab).iter().enumerate() {
            assert_eq!(v, if list.contains(&(r as u32)) { singles[last][r] } else { i64::MIN }, "{}: listed row {r}", simd.name());
        }
        // Three cores, in batches and one column at a time.
        let mate = neuro_kernels::pair::Mate::new();
        let three = Model { mate: Some(&mate), ..coarse };
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|sc| {
            for _ in 0..2 {
                sc.spawn(|| mate.serve(|| stop.load(std::sync::atomic::Ordering::Acquire)));
            }
            while mate.helpers() < 2 {
                std::thread::yield_now();
            }
            for _ in 0..3 {
                let mut mem = Mem::new(4);
                let (mut kv, mut w) = mem.split(4);
                for (c, chunk) in toks[..8].chunks(4).enumerate() {
                    three.forward(simd, chunk, 4 * c, &mut kv, &mut w, Head::All).unwrap();
                    for j in 0..chunk.len() {
                        assert!(w.logits_of(j, D.vocab) == &singles[4 * c + j][..], "{} three cores: batch column {j} of chunk {c}", simd.name());
                    }
                }
                for pos in 8..toks.len() {
                    three.forward(simd, &[toks[pos]], pos, &mut kv, &mut w, Head::All).unwrap();
                    assert!(w.logits_of(0, D.vocab) == &singles[pos][..], "{} three cores: one column at {pos}", simd.name());
                }
                assert!(kv.vals == ref_vals && kv.shifts == ref_shifts, "{} three cores: the caches differ", simd.name());
            }
            stop.store(true, std::sync::atomic::Ordering::Release);
        });
        println!("{}: batches, listed rows and three cores (the helpers ran {} pieces) gave the one-token scalar answer", simd.name(), mate.helped());
    }
    // The GGUF layout has no cheaper product: a pass fails, it does not fall back to other numbers.
    let unpacked = Model { coarse: true, ..m };
    let mut mem = Mem::new(1);
    let (mut kv, mut w) = mem.split(1);
    assert!(unpacked.forward(Simd::SCALAR, &[1], 0, &mut kv, &mut w, Head::All).is_err());
}
