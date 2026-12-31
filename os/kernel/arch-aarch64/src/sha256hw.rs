// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Multicore plan M1.4 (first half): SHA-256 on the Armv8 SHA2 instructions (`SHA256H`, `SHA256H2`, `SHA256SU0`,
//! `SHA256SU1`), for the kernel's large digests on core 0 (the 1.1 GB model verify is 7,986 ms in software there).
//!
//! The kernel builds softfloat and never touches V0..V31 itself. `compress` opens `CPACR_EL1.FPEN` for the block
//! loop, uses V0..V7, V16 and V17, zeroes them, and puts `CPACR_EL1` back exactly as it found it. Who else owns
//! those registers:
//!
//! * no one on core 0 outside an EL0 excursion: the one FP grantee (ADR 0072) has its registers in its save area
//!   between excursions (eager save and restore), and every other EL0 server traps on FP;
//! * an IRQ taken inside the loop runs softfloat EL1 code and does not write `CPACR_EL1`.
//!
//! So the caller's contract is: EL1, not inside an EL0 excursion, and not from an IRQ handler.
//!
//! The digest is the FIPS 180-4 function: `selftest` checks the standard vectors, and the kernel's `[P-sha256-hw]`
//! compares it with the software implementation over lengths that cross every padding case.

use core::arch::{asm, global_asm};

const FPEN_MASK: u64 = 0b11 << 20;

/// FIPS 180-4 §4.2.2.
static K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// FIPS 180-4 §5.3.3.
const H0: [u32; 8] =
    [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

// x0 = state (8 words, host order), x1 = data, x2 = block count (> 0), x3 = K.
// V0 = ABCD, V1 = EFGH, V2/V3 = the state at the start of the block, V4..V7 = the message schedule,
// V16 = K + W, V17 = ABCD before SHA256H (SHA256H2 needs it).
global_asm!(
    r#"
    .pushsection .text.hq_sha256_blocks, "ax"
    .arch_extension fp
    .arch_extension simd
    .arch_extension sha2

    // Four rounds on \m0, then the next four schedule words into \m0.
    .macro hq_sha_r4s m0, m1, m2, m3
    ld1     {v16.4s}, [x4], #16
    add     v16.4s, v16.4s, \m0\().4s
    mov     v17.16b, v0.16b
    sha256h   q0, q1, v16.4s
    sha256h2  q1, q17, v16.4s
    sha256su0 \m0\().4s, \m1\().4s
    sha256su1 \m0\().4s, \m2\().4s, \m3\().4s
    .endm

    // Four rounds on \m0 (rounds 48..63: the schedule is complete).
    .macro hq_sha_r4 m0
    ld1     {v16.4s}, [x4], #16
    add     v16.4s, v16.4s, \m0\().4s
    mov     v17.16b, v0.16b
    sha256h   q0, q1, v16.4s
    sha256h2  q1, q17, v16.4s
    .endm

    .global hq_sha256_blocks
    .type hq_sha256_blocks, %function
hq_sha256_blocks:
    ld1     {v0.4s, v1.4s}, [x0]
1:
    ld1     {v4.16b, v5.16b, v6.16b, v7.16b}, [x1], #64
    rev32   v4.16b, v4.16b
    rev32   v5.16b, v5.16b
    rev32   v6.16b, v6.16b
    rev32   v7.16b, v7.16b
    mov     v2.16b, v0.16b
    mov     v3.16b, v1.16b
    mov     x4, x3
    mov     w5, #3
2:
    hq_sha_r4s v4, v5, v6, v7
    hq_sha_r4s v5, v6, v7, v4
    hq_sha_r4s v6, v7, v4, v5
    hq_sha_r4s v7, v4, v5, v6
    subs    w5, w5, #1
    b.ne    2b
    hq_sha_r4 v4
    hq_sha_r4 v5
    hq_sha_r4 v6
    hq_sha_r4 v7
    add     v0.4s, v0.4s, v2.4s
    add     v1.4s, v1.4s, v3.4s
    subs    x2, x2, #1
    b.ne    1b
    st1     {v0.4s, v1.4s}, [x0]
    movi    v0.16b, #0
    movi    v1.16b, #0
    movi    v2.16b, #0
    movi    v3.16b, #0
    movi    v4.16b, #0
    movi    v5.16b, #0
    movi    v6.16b, #0
    movi    v7.16b, #0
    movi    v16.16b, #0
    movi    v17.16b, #0
    ret
    .size hq_sha256_blocks, . - hq_sha256_blocks

    .purgem hq_sha_r4s
    .purgem hq_sha_r4
    .arch_extension nosha2
    .arch_extension nosimd
    .arch_extension nofp
    .popsection
"#,
    options(raw)
);

extern "C" {
    fn hq_sha256_blocks(state: *mut u32, data: *const u8, blocks: usize, k: *const u32);
}

/// `ID_AA64ISAR0_EL1.SHA2` >= 1: the four SHA-256 instructions are present (CM5's A76 and the QEMU gate's A72: yes).
pub fn available() -> bool {
    let v: u64;
    unsafe { asm!("mrs {}, id_aa64isar0_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    (v >> 12) & 0xf >= 1
}

/// The compression function over `data` (whole 64-byte blocks; a tail shorter than a block is ignored).
///
/// Contract (see the module text): EL1, `available()`, not inside an EL0 excursion, not from an IRQ handler.
fn compress(state: &mut [u32; 8], data: &[u8]) {
    let blocks = data.len() / 64;
    if blocks == 0 {
        return;
    }
    let before: u64;
    unsafe {
        asm!("mrs {}, cpacr_el1", out(reg) before, options(nomem, nostack, preserves_flags));
        asm!("msr cpacr_el1, {}", "isb", in(reg) before | FPEN_MASK, options(nomem, nostack, preserves_flags));
        hq_sha256_blocks(state.as_mut_ptr(), data.as_ptr(), blocks, K.as_ptr());
        asm!("msr cpacr_el1, {}", "isb", in(reg) before, options(nomem, nostack, preserves_flags));
    }
}

/// Runs `f` with the registers open and gives it the function for one block: for work of many single blocks, where opening
/// them for each would cost more than the block. Same contract as `compress`; `f` must not wait or enter an EL0 server.
pub fn window<R>(f: impl FnOnce(fn(&mut [u32; 8], &[u8; 64])) -> R) -> R {
    fn one(state: &mut [u32; 8], b: &[u8; 64]) {
        unsafe { hq_sha256_blocks(state.as_mut_ptr(), b.as_ptr(), 1, K.as_ptr()) };
    }
    let before: u64;
    unsafe {
        asm!("mrs {}, cpacr_el1", out(reg) before, options(nostack, preserves_flags));
        asm!("msr cpacr_el1, {}", "isb", in(reg) before | FPEN_MASK, options(nostack, preserves_flags));
    }
    let r = f(one);
    unsafe { asm!("msr cpacr_el1, {}", "isb", in(reg) before, options(nostack, preserves_flags)) };
    r
}

/// The counter and its frequency, to keep a slice of work short.
pub fn ticks() -> (u64, u64) {
    let (t, f): (u64, u64);
    unsafe { asm!("mrs {}, cntpct_el0", "mrs {}, cntfrq_el0", out(reg) t, out(reg) f, options(nomem, nostack, preserves_flags)) };
    (t, f)
}

/// Streaming SHA-256 on the SHA2 instructions. Check `available()` first.
pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    fill: usize,
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Sha256 { h: H0, buf: [0; 64], fill: 0, len: 0 }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.fill != 0 {
            let take = (64 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + take].copy_from_slice(&data[..take]);
            self.fill += take;
            data = &data[take..];
            if self.fill < 64 {
                return;
            }
            compress(&mut self.h, &self.buf);
            self.fill = 0;
        }
        let whole = data.len() & !63;
        compress(&mut self.h, &data[..whole]);
        let tail = &data[whole..];
        self.buf[..tail.len()].copy_from_slice(tail);
        self.fill = tail.len();
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.buf[self.fill] = 0x80;
        self.buf[self.fill + 1..].fill(0);
        if self.fill >= 56 {
            compress(&mut self.h, &self.buf);
            self.buf.fill(0);
        }
        self.buf[56..].copy_from_slice(&bits.to_be_bytes());
        compress(&mut self.h, &self.buf);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// One-shot digest. Check `available()` first.
pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut s = Sha256::new();
    s.update(data);
    s.finalize()
}

/// The current `CPACR_EL1.FPEN` field, for the gate's "left as found" check.
pub fn fpen() -> u64 {
    let v: u64;
    unsafe { asm!("mrs {}, cpacr_el1", out(reg) v, options(nomem, nostack, preserves_flags)) };
    (v & FPEN_MASK) >> 20
}

/// The FIPS 180-4 / NIST CAVS vectors: empty, "abc", the 448-bit two-block message, and one million 'a' fed in
/// uneven pieces (so the buffered path, the whole-block path and both padding cases all run).
pub fn selftest() -> bool {
    const EMPTY: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae,
        0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    ];
    const ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03,
        0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    const TWO_BLOCK: [u8; 32] = [
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39, 0xa3, 0x3c,
        0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
    ];
    const MILLION_A: [u8; 32] = [
        0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67, 0xf1, 0x80,
        0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0,
    ];
    if !available() {
        return false;
    }
    let mut ok = digest(b"") == EMPTY && digest(b"abc") == ABC;
    ok &= digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") == TWO_BLOCK;
    let a = [b'a'; 1009];
    let mut s = Sha256::new();
    let mut left = 1_000_000usize;
    let mut step = 1usize;
    while left != 0 {
        let n = step.min(left).min(a.len());
        s.update(&a[..n]);
        left -= n;
        step = step * 7 % 1009 + 1;
    }
    ok && s.finalize() == MILLION_A
}
