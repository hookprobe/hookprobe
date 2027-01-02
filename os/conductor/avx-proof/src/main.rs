// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bare-metal differential test: the AVX2 kernels against the scalar reference, on an emulated x86-64 with no operating
//! system. PASS/FAIL on the serial port; the exit status is QEMU's `isa-debug-exit`: 33 for a pass, 35 for a failure.
//! Under `-icount shift=0` the time stamp counter counts executed instructions, and the last lines compare the two sets.
#![no_std]
#![no_main]

use conductor_engine_entry::path;
use core::arch::{asm, global_asm, x86_64::{__cpuid_count, _rdtsc, _xgetbv}};
use core::fmt::Write;
use core::ptr::addr_of_mut;
use neuro_kernels::{hp, kq::{self, Kq}, kqf, kqp, q8::Act, Simd};

global_asm!(
    r#"
    .section .note.pvh, "a", @note
    .align 4
    .long 4, 4, 18                  // name and value length; XEN_ELFNOTE_PHYS32_ENTRY
    .asciz "Xen"
    .long _start

    .section .text.boot, "ax"
    .code32
    .global _start
_start:                             // 32-bit protected mode, paging off
    cli
    mov esp, offset __stack_top
    // Identity map of the first GiB in 2 MiB pages.
    mov eax, offset pdpt + 3
    mov [pml4], eax
    mov eax, offset pd + 3
    mov [pdpt], eax
    xor ecx, ecx
2:  mov eax, ecx
    shl eax, 21
    or eax, 0x83
    mov [pd + ecx * 8], eax
    inc ecx
    cmp ecx, 512
    jne 2b
    mov eax, offset pml4
    mov cr3, eax
    mov eax, cr4
    or eax, 0x620                   // PAE, OSFXSR, OSXMMEXCPT
    mov cr4, eax
    mov ecx, 0xC0000080             // EFER.LME
    rdmsr
    or eax, 0x100
    wrmsr
    mov eax, cr0
    and eax, 0xFFFFFFF3             // EM and TS off
    or eax, 0x80000002              // paging on, MP
    mov cr0, eax
    lgdt [gdtr]
    push 8
    mov eax, offset long_mode
    push eax
    retf
    .code64
long_mode:
    xor eax, eax
    mov ss, ax
    mov ds, ax
    mov es, ax
    lea rsp, [rip + __stack_top]
    call main
3:  hlt
    jmp 3b

    .section .data.boot, "aw"
    .balign 4096
pml4: .space 4096
pdpt: .space 4096
pd:   .space 4096
gdt:  .quad 0, 0x00209A0000000000   // code, 64-bit, ring 0
gdtr: .word 15
      .long gdt
"#
);

struct Serial;
impl Write for Serial {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            // SAFETY: the data port of QEMU's first serial port; it takes a byte at any time.
            unsafe { asm!("out dx, al", in("dx") 0x3f8u16, in("al") b, options(nomem, nostack)) };
        }
        Ok(())
    }
}

/// QEMU ends with `2 · code + 1`.
fn exit(code: u32) -> ! {
    // SAFETY: the port of `isa-debug-exit`.
    unsafe { asm!("out dx, eax", in("dx") 0xf4u16, in("eax") code, options(nomem, nostack)) };
    loop {
        // SAFETY: waits; reached only without that device.
        unsafe { asm!("hlt") };
    }
}

macro_rules! fail {
    ($($a:tt)*) => {{ let _ = writeln!(Serial, $($a)*); exit(17) }};
}

#[panic_handler]
fn panic(i: &core::panic::PanicInfo) -> ! {
    fail!("PANIC {i}")
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[no_mangle]
extern "C" fn main() -> ! {
    let mut u = Serial;
    let (l1, l7) = (__cpuid_count(1, 0), __cpuid_count(7, 0));
    let (xsave, avx) = (l1.ecx >> 26 & 1 == 1, l1.ecx >> 28 & 1 == 1);
    // The choice at each step of switching the registers on, from the registers themselves.
    let read = || {
        // SAFETY: CR4.OSXSAVE is set when CPUID says so.
        let xcr0 = if __cpuid_count(1, 0).ecx >> 27 & 1 == 1 { unsafe { _xgetbv_0() } } else { 0 };
        path::for_x86(__cpuid_count(1, 0).ecx, l7.ebx, xcr0)
    };
    let before = read();
    if xsave {
        // SAFETY: CPUID says that CR4.OSXSAVE exists; only that bit changes.
        unsafe { asm!("mov {t}, cr4", "or {t}, 0x40000", "mov cr4, {t}", t = out(reg) _, options(nostack)) };
    }
    let half = read();
    if xsave && avx {
        // SAFETY: XCR0 is there, and the CPU has the three parts: x87, SSE, AVX.
        unsafe { asm!("xsetbv", in("ecx") 0, in("edx") 0, in("eax") 7, options(nomem, nostack)) };
    }
    let after = read();
    let _ = writeln!(u, "avx-proof: CPUID.7.0:EBX {:#x}, path {before} with XSAVE off, {half} with XCR0 as at reset, {after} with the registers on", l7.ebx);
    if before != path::SCALAR || half != path::SCALAR || (after == path::AVX2) != (xsave && avx && l7.ebx >> 5 & 1 == 1) {
        fail!("FAIL: the choice of the set");
    }
    if after != path::AVX2 {
        let _ = writeln!(u, "PASS: this CPU has no AVX2 and gets the scalar set");
        exit(16)
    }
    // SAFETY: AVX2 and its registers were just read as present and enabled.
    let simd = unsafe { Simd::avx2() };
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    matrices(&mut u, simd, &mut rng);
    attention(&mut u, simd, &mut rng);
    exit(16)
}

/// # Safety
/// CR4.OSXSAVE is set.
#[target_feature(enable = "xsave")]
unsafe fn _xgetbv_0() -> u64 {
    // SAFETY: the caller's promise.
    unsafe { _xgetbv(0) }
}

const ROWS: usize = 8;
const COLS: usize = 768;
const N: usize = 16;
const MAT: usize = ROWS * COLS * 2;

/// Packed `Q4_K` and `Q6_K` matrices under the cheaper product, one column and sixteen. One round in three has side bytes
/// and steps that the packer and the quantiser never write, and input bytes of −128.
fn matrices(u: &mut Serial, simd: Simd, rng: &mut Rng) {
    static mut G: [u8; MAT] = [0; MAT];
    static mut P: [u8; MAT] = [0; MAT];
    static mut Q: [[i8; COLS]; N] = [[0; COLS]; N];
    static mut S: [[(i32, i32); COLS / 32]; N] = [[(0, 0); COLS / 32]; N];
    static mut A: [[i64; ROWS]; N] = [[0; ROWS]; N];
    static mut B: [[i64; ROWS]; N] = [[0; ROWS]; N];
    // SAFETY: one core, and this function runs once.
    let (g, p, q, s, a, b) = unsafe { (&mut *addr_of_mut!(G), &mut *addr_of_mut!(P), &mut *addr_of_mut!(Q), &mut *addr_of_mut!(S), &mut *addr_of_mut!(A), &mut *addr_of_mut!(B)) };
    let (mut products, mut cost) = (0u32, [[[0u64; 2]; 2]; 2]);
    for round in 0..240u32 {
        let (ki, kind) = if round % 2 == 0 { (0, Kq::Q4K) } else { (1, Kq::Q6K) };
        let (g, p) = (&mut g[..ROWS * kind.row_bytes(COLS)], &mut p[..kqp::packed_bytes(kind, ROWS, COLS)]);
        g.iter_mut().for_each(|b| *b = match round % 5 { 0 => 0xff, 1 => 0, _ => rng.next() as u8 });
        for b in g.chunks_exact_mut(kind.block_bytes()) {
            for at in match kind { Kq::Q4K => [0, 2], Kq::Q6K => [208, 208] } {
                let bits = (((rng.next() % 31) as u16) << 10) | (rng.next() as u16 & 0x83ff);
                b[at..at + 2].copy_from_slice(&bits.to_le_bytes());
            }
        }
        let mut ok = kqp::pack(kind, g, ROWS, COLS, p);
        for (q, s) in q.iter_mut().zip(s.iter_mut()) {
            let mut x = [0i64; COLS];
            x.iter_mut().for_each(|v| *v = if round % 7 == 0 { i64::from(i32::MAX) } else { (rng.next() as i64) >> (30 + rng.next() % 8) });
            ok &= kqf::quantize(&x, q, s);
        }
        let odd = round % 3 == 2;
        if odd {
            let (first, every, n) = match kind { Kq::Q4K => (32, 144, 16), Kq::Q6K => (16, 416, 32) };
            for rec in p.chunks_exact_mut(kqp::group_bytes(kind)) {
                rec[first..].chunks_mut(every).for_each(|c| c[..n].iter_mut().for_each(|b| *b = rng.next() as u8));
            }
            for (q, s) in q.iter_mut().zip(s.iter_mut()) {
                q.iter_mut().for_each(|v| *v = if round % 4 == 0 { -128 } else { rng.next() as i8 });
                s.as_chunks_mut::<8>().0.iter_mut().for_each(|b| {
                    b[2].1 = rng.next() as i32;
                    b.iter_mut().for_each(|v| v.0 = rng.next() as i32);
                });
            }
        }
        let wexp = kq::wexp(kind, g) + 2 * i32::from(odd);
        let xs: [Act; N] = core::array::from_fn(|j| Act { q: &q[j], scale: &s[j] });
        for (ni, n) in [1, N].into_iter().enumerate() {
            a.iter_mut().chain(b.iter_mut()).for_each(|v| *v = [0; ROWS]);
            for (si, (set, out)) in [(Simd::SCALAR, &mut *a), (simd, &mut *b)].into_iter().enumerate() {
                // SAFETY: reads a counter.
                let t = unsafe { _rdtsc() };
                ok &= kqf::matvec_multi(set, kind, p, ROWS, &xs[..n], wexp, |j, r, v| out[j][r] = v);
                // SAFETY: as above.
                cost[ki][ni][si] += unsafe { _rdtsc() } - t;
            }
            if !ok || a != b {
                fail!("FAIL round {round} {kind:?} columns {n}");
            }
            products += 1;
        }
    }
    let _ = writeln!(u, "PASS cheaper product: {products} products of {ROWS}x{COLS}, both kinds, 1 and {N} columns, {} identical to the scalar reference", simd.name());
    let _ = writeln!(u, "Instructions a product of two bytes, scalar and {} (valid only under -icount shift=0):", simd.name());
    for (ki, kind) in ["Q4_K", "Q6_K"].into_iter().enumerate() {
        for (ni, n) in [1, N].into_iter().enumerate() {
            let macs = (120 * ROWS * COLS * n) as u64;
            let [x, y] = cost[ki][ni].map(|c| c * 1000 / macs);
            let _ = writeln!(u, "  {kind}, {n:2} columns: {}.{:03} and {}.{:03}", x / 1000, x % 1000, y / 1000, y % 1000);
        }
    }
}

/// Attention of one head and of a pair over cached positions, lengths with and without a remainder.
fn attention(u: &mut Serial, simd: Simd, rng: &mut Rng) {
    const D: usize = 131;
    const T: usize = 37;
    static mut K: [i16; D * T] = [0; D * T];
    static mut V: [i16; D * T] = [0; D * T];
    // SAFETY: as in `matrices`.
    let (k, v) = unsafe { (&mut *addr_of_mut!(K), &mut *addr_of_mut!(V)) };
    let mut heads = 0;
    for round in 0..600u32 {
        let (d, t) = (1 + (rng.next() % D as u64) as usize, 1 + (rng.next() % T as u64) as usize);
        k.iter_mut().chain(v.iter_mut()).for_each(|x| *x = match round % 6 { 0 => -32768, 1 => 32767, _ => rng.next() as i16 });
        let (mut ks, mut vs) = ([0u8; T], [0u8; T]);
        ks.iter_mut().chain(vs.iter_mut()).for_each(|s| *s = (rng.next() % 12) as u8);
        let mut q = [[0i64; D]; 2];
        q.iter_mut().flatten().for_each(|x| *x = if round % 5 == 0 { i64::from(i32::MIN) } else { (rng.next() as i64) >> 42 });
        // A small scale keeps many positions alive, a large one leaves few.
        let scale = [0x3d00_0000u32, 0x3400_0000, 0x3a00_0000][(round % 3) as usize];
        let (mut qq, mut w, mut o) = ([[0i32; D]; 2], [[0i64; T]; 2], [[[0i64; D]; 2]; 2]);
        let [scalar, fast] = &mut o;
        let mut ok = true;
        for (q, out) in q.iter().zip(scalar.iter_mut()) {
            ok &= hp::attend(&q[..d], k, &ks, v, &vs, t, scale, &mut qq[0][..d], &mut w[0], &mut out[..d]);
        }
        let ([qa, qb], [wa, wb], [oa, ob]) = (&mut qq, &mut w, fast);
        ok &= hp::attend_pair_with(simd, [&q[0][..d], &q[1][..d]], k, &ks, v, &vs, t, scale, [&mut qa[..d], &mut qb[..d]], [wa, wb], [&mut oa[..d], &mut ob[..d]]);
        if !ok || o[0] != o[1] {
            fail!("FAIL attention round {round}: {t} positions of {d}");
        }
        heads += 2;
    }
    let _ = writeln!(u, "PASS attention: {heads} heads, 1 to {D} values and 1 to {T} positions, {} identical to the scalar reference", simd.name());
}
