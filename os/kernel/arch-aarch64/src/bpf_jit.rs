// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P6b/P8 — BPF JIT: general native aarch64 codegen.
//!
//! `compile(prog)` is a two-pass compiler for the verified RFC 9669 ISA subset
//! the interpreter (`kernel::bpf::run`) supports: LDX_B/H/W, MOV/ADD/AND/LSH/OR
//! (K and X forms), the conditional-jump family, and EXIT. It emits native ARM64
//! into a fresh frame, W^X-locks it (RO+executable via `map_code_page`), and
//! returns a callable `extern "C" fn(*const u8) -> u64`. The datapath calls the
//! JIT'd rule on the hot path (interpreter is the fallback), so verdicts run at
//! native speed.
//!
//! **Soundness of the elided bounds checks.** The PREVAIL-style verifier
//! (`bpf::verify_prevail`) proves, statically, that for every packet of length
//! `>= min_len` *every* load is in-bounds. The JIT therefore emits raw loads with
//! NO per-load bounds branch — and the caller MUST only invoke the compiled code
//! when `len >= min_len` (the packet engine does; otherwise it uses the
//! interpreter, which bounds-checks). This is exactly how production BPF JITs
//! elide the checks the verifier has already discharged.
//!
//! Register map: BPF R0..R10 -> ARM64 x0..x10 (all caller-saved). A program with no
//! CALL is a leaf: no prologue, EXIT is just `ret`. Scratch: x14, x15.
//!
//! **CALL (0x85)** — `compile_with_helper` only. The program then gets a 96-byte frame
//! (x29/x30 + a save area): each CALL saves x1..x10 (BPF R1..R10), puts the helper id
//! in x0, `blr`s the kernel's `extern "C"` dispatcher `(id, R1, R2) -> R0` (address
//! passed in, not hard-coded), and restores x1..x10 — so every register except R0 is
//! exactly what the interpreter (which never scrubs R1..R5) has after the call. Only
//! helper ids in the caller's allowlist are compiled; anything else declines (the rule
//! stays on the interpreter). EXIT pops the frame before `ret`. No `alloc`: the compiler
//! emits straight into the (single-page) executable frame with fixed-size
//! side tables.

// --- ARM64 instruction encoders (little-endian u32 words) -------------------
#[inline]
fn mov_reg(rd: u32, rm: u32) -> u32 {
    0xAA0003E0 | (rm << 16) | rd // ORR Xd, XZR, Xm
}
#[inline]
fn movz(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xD2800000 | (shift << 21) | ((imm16 as u32) << 5) | rd
}
#[inline]
fn movk(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xF2800000 | (shift << 21) | ((imm16 as u32) << 5) | rd
}
#[inline]
fn movn(rd: u32, imm16: u16, shift: u32) -> u32 {
    0x92800000 | (shift << 21) | ((imm16 as u32) << 5) | rd
}
#[inline]
fn add_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8B000000 | (rm << 16) | (rn << 5) | rd
}
#[inline]
fn orr_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0xAA000000 | (rm << 16) | (rn << 5) | rd
}
#[inline]
fn and_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8A000000 | (rm << 16) | (rn << 5) | rd
}
#[inline]
fn eor_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0xCA000000 | (rm << 16) | (rn << 5) | rd // EOR Xd, Xn, Xm
}
#[inline]
fn lsl_imm(rd: u32, rn: u32, sh: u32) -> u32 {
    // LSL Xd, Xn, #sh  == UBFM Xd, Xn, #(-sh mod 64), #(63-sh)
    let sh = sh & 63;
    let immr = (64 - sh) & 63;
    let imms = 63 - sh;
    0xD3400000 | (immr << 16) | (imms << 10) | (rn << 5) | rd
}
#[inline]
fn cmp_reg(rn: u32, rm: u32) -> u32 {
    0xEB00001F | (rm << 16) | (rn << 5) // SUBS XZR, Xn, Xm
}
#[inline]
fn tst_reg(rn: u32, rm: u32) -> u32 {
    0xEA00001F | (rm << 16) | (rn << 5) // ANDS XZR, Xn, Xm
}
#[inline]
fn ldrb(rt: u32, rn: u32) -> u32 {
    0x39400000 | (rn << 5) | rt // LDRB Wt, [Xn]
}
#[inline]
fn ldrh(rt: u32, rn: u32) -> u32 {
    0x79400000 | (rn << 5) | rt // LDRH Wt, [Xn]
}
#[inline]
fn ldr_w(rt: u32, rn: u32) -> u32 {
    0xB9400000 | (rn << 5) | rt // LDR Wt, [Xn]
}
/// STP Xt, Xt2, [Xn, #imm]! (pre-index, imm multiple of 8 in -512..504)
#[inline]
fn stp_pre(rt: u32, rt2: u32, rn: u32, imm: i32) -> u32 {
    0xA9800000 | ((((imm / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
/// STP Xt, Xt2, [Xn, #imm] (signed offset)
#[inline]
fn stp_off(rt: u32, rt2: u32, rn: u32, imm: i32) -> u32 {
    0xA9000000 | ((((imm / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
/// LDP Xt, Xt2, [Xn, #imm] (signed offset)
#[inline]
fn ldp_off(rt: u32, rt2: u32, rn: u32, imm: i32) -> u32 {
    0xA9400000 | ((((imm / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
/// LDP Xt, Xt2, [Xn], #imm (post-index)
#[inline]
fn ldp_post(rt: u32, rt2: u32, rn: u32, imm: i32) -> u32 {
    0xA8C00000 | ((((imm / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
/// BLR Xn
#[inline]
fn blr(rn: u32) -> u32 {
    0xD63F0000 | (rn << 5)
}
const SP: u32 = 31;
const FRAME: i32 = 96; // x29/x30 + x1..x10 (16-byte aligned)
const CALL_REG: u32 = 16; // x16 (IP0): the helper address

#[inline]
fn ret() -> u32 {
    0xD65F03C0
}
#[inline]
fn bcond(cond: u32) -> u32 {
    0x54000000 | cond // B.cond with imm19 = 0 (patched later)
}
#[inline]
fn patch_bcond(word: u32, delta_insns: i32) -> u32 {
    let imm19 = (delta_insns as u32) & 0x7FFFF;
    (word & !0x00FF_FFE0) | (imm19 << 5)
}

const SCRATCH: u32 = 14; // x14
const SCRATCH2: u32 = 15; // x15
const MAX_INSNS: usize = 256; // rules are small; one 4 KiB code page
const PAGE_WORDS: usize = 1024; // 4096 / 4

/// A fixed-capacity code emitter writing straight into the executable frame.
struct Emit {
    p: *mut u32,
    pos: usize,
    overflow: bool,
}
impl Emit {
    #[inline]
    fn push(&mut self, w: u32) {
        if self.pos >= PAGE_WORDS {
            self.overflow = true;
            return;
        }
        unsafe { core::ptr::write_volatile(self.p.add(self.pos), w) };
        self.pos += 1;
    }
    #[inline]
    fn patch(&mut self, idx: usize, w: u32) {
        unsafe { core::ptr::write_volatile(self.p.add(idx), w) };
    }
    #[inline]
    fn at(&self, idx: usize) -> u32 {
        unsafe { core::ptr::read_volatile(self.p.add(idx)) }
    }
}

/// Materialize a sign-extended 32-bit immediate into x`rd` (BPF imm is i32, used
/// as `imm as i64 as u64`). Emits 1-2 words.
fn emit_imm(e: &mut Emit, rd: u32, imm: i32) {
    let v = imm as i64 as u64;
    if imm >= 0 {
        let lo = (v & 0xFFFF) as u16;
        let hi = ((v >> 16) & 0xFFFF) as u16;
        e.push(movz(rd, lo, 0));
        if hi != 0 {
            e.push(movk(rd, hi, 1));
        }
    } else {
        // MOVN sets all higher bits to 1 (correct sign extension for i32).
        let nlo = ((!v) & 0xFFFF) as u16;
        e.push(movn(rd, nlo, 0));
        let hi = ((v >> 16) & 0xFFFF) as u16;
        if hi != 0xFFFF {
            e.push(movk(rd, hi, 1));
        }
    }
}

/// Materialize a full 64-bit value into x`rd` (1-4 words). Used by constant
/// blinding, where the blinded value and key span all 64 bits.
fn emit_u64(e: &mut Emit, rd: u32, val: u64) {
    e.push(movz(rd, (val & 0xFFFF) as u16, 0));
    for (sh, shift) in [(16, 1u32), (32, 2), (48, 3)] {
        let h = ((val >> sh) & 0xFFFF) as u16;
        if h != 0 {
            e.push(movk(rd, h, shift));
        }
    }
}

/// A per-compile blinding key from the ARM generic counter — unpredictable to a
/// static attacker, so JIT-spray can't plant a chosen constant. Never 0 (a 0 key
/// is a no-op blind). Not cryptographic; the goal is defeating gadget planting.
fn blind_key() -> u64 {
    let c: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) c, options(nomem, nostack)) };
    c | 0xA5A5_0001_5A5A_0001 // fold in fixed nonzero bits so the key is never trivial
}

/// Constant blinding for `MOV64_K` (the main JIT-spray vector): emit `rd =
/// (imm^key)`, `scratch = key`, `rd ^= scratch` — so the target immediate `imm`
/// (an attacker-chosen gadget address in a hostile rule) NEVER appears verbatim
/// in the emitted code. Transparent: `rd` ends up = `imm` (JIT still == interp).
/// Since HEQK's rules are all signed, this is mandatory defense-in-depth (per the
/// BPF_THREAT_PLANE hardening + the Linux JIT constant-blinding design).
fn emit_mov_k_blinded(e: &mut Emit, rd: u32, imm: i32, key: u64) {
    let target = imm as i64 as u64;
    emit_u64(e, rd, target ^ key);
    emit_u64(e, SCRATCH2, key);
    e.push(eor_reg(rd, rd, SCRATCH2));
}

/// Compile a **verified** BPF program to native ARM64. Returns the entry VA (to
/// be transmuted to `extern "C" fn(*const u8) -> u64`) or None on an unsupported
/// op / too-large program / allocation failure. The program MUST have passed
/// `bpf::verify_prevail` first (forward-only jumps, packet-relative loads).
pub fn compile(prog: &[u64]) -> Option<usize> {
    compile_with_helper(prog, 0, 0)
}

/// As `compile`, plus BPF CALL: `helper` is the address of the kernel's
/// `extern "C" fn(id: u64, r1: u64, r2: u64) -> u64` dispatcher and `allowed` a bitmask of
/// helper ids the JIT may call (bit `id`). A CALL to any other id — or any CALL when
/// `helper == 0` — declines the whole program (it stays on the interpreter).
pub fn compile_with_helper(prog: &[u64], helper: usize, allowed: u64) -> Option<usize> {
    let n = prog.len();
    let mut has_call = false;
    for &ins in prog {
        if (ins & 0xff) as u8 == 0x85 {
            let id = ((ins >> 32) & 0xffff_ffff) as u32;
            if helper == 0 || id >= 64 || allowed & (1u64 << id) == 0 {
                return None;
            }
            has_call = true;
        }
    }
    if n == 0 || n > MAX_INSNS {
        return None;
    }
    // Acquire a writable code frame: the CM5 runtime pool (identity-mapped RW in
    // GB0) on metal, or the `Mmu` HAL reserve on QEMU. The code is emitted through
    // this writable view, then published RO+X at a separate exec VA (W^X).
    let frame = acquire_code_frame();
    if frame == 0 {
        return None;
    }
    let mut e = Emit { p: frame as *mut u32, pos: 0, overflow: false };
    let mut bpf_start = [0usize; MAX_INSNS + 1];
    let mut fixups: [(usize, usize); MAX_INSNS] = [(0, 0); MAX_INSNS];
    let mut nfix = 0usize;
    let key = blind_key(); // per-compile constant-blinding key (defeats JIT-spray)

    // A calling program needs a frame (x29/x30 + the x1..x10 save area).
    if has_call {
        e.push(stp_pre(29, 30, SP, -FRAME));
        e.push(0x910003FD); // ADD x29, sp, #0
    }
    // Prologue: R1 = pkt (arg x0); R0 = 0. Set R1 from x0 before zeroing R0(=x0).
    e.push(mov_reg(1, 0));
    e.push(movz(0, 0, 0));

    for pc in 0..n {
        bpf_start[pc] = e.pos;
        let ins = prog[pc];
        let op = (ins & 0xff) as u8;
        let dst = ((ins >> 8) & 0xf) as u32;
        let src = ((ins >> 12) & 0xf) as u32;
        let off = ((ins >> 16) & 0xffff) as u16 as i16;
        let imm = ((ins >> 32) & 0xffff_ffff) as u32 as i32;

        match op {
            0x71 | 0x69 | 0x61 => {
                // LDX_B/H/W dst = *(uW*)(src+off): addr = R[src]+off in scratch.
                emit_imm(&mut e, SCRATCH, off as i32);
                e.push(add_reg(SCRATCH, src, SCRATCH));
                match op {
                    0x71 => e.push(ldrb(dst, SCRATCH)),
                    0x69 => e.push(ldrh(dst, SCRATCH)),
                    _ => e.push(ldr_w(dst, SCRATCH)),
                }
            }
            0xb7 => emit_mov_k_blinded(&mut e, dst, imm, key), // MOV64_K (blinded)
            0xbf => e.push(mov_reg(dst, src)),             // MOV64_X
            0x07 => {
                emit_imm(&mut e, SCRATCH, imm); // ADD64_K
                e.push(add_reg(dst, dst, SCRATCH));
            }
            0x0f => e.push(add_reg(dst, dst, src)),        // ADD64_X
            0x57 => {
                emit_imm(&mut e, SCRATCH, imm); // AND64_K
                e.push(and_reg(dst, dst, SCRATCH));
            }
            0x67 => e.push(lsl_imm(dst, dst, (imm as u32) & 63)), // LSH64_K
            0x4f => e.push(orr_reg(dst, dst, src)),               // OR64_X
            0x15 | 0x25 | 0x35 | 0x45 | 0x55 | 0x1d | 0x2d | 0x3d | 0x4d | 0x5d => {
                // Conditional jump: compare dst vs (imm|src), branch to pc+1+off.
                let is_x = op & 0x08 != 0;
                let rhs = if is_x {
                    src
                } else {
                    emit_imm(&mut e, SCRATCH2, imm);
                    SCRATCH2
                };
                if (op & 0xf0) == 0x40 {
                    e.push(tst_reg(dst, rhs)); // JSET
                } else {
                    e.push(cmp_reg(dst, rhs));
                }
                let cond: u32 = match op & 0xf0 {
                    0x10 => 0, // JEQ -> EQ
                    0x20 => 8, // JGT -> HI
                    0x30 => 2, // JGE -> HS
                    0x40 => 1, // JSET -> NE
                    _ => 1,    // JNE -> NE
                };
                let target = (pc as i64 + 1 + off as i64) as usize;
                if nfix < MAX_INSNS {
                    fixups[nfix] = (e.pos, target);
                    nfix += 1;
                }
                e.push(bcond(cond));
            }
            0x85 => {
                // CALL: save R1..R10, x0 = id, blr dispatcher(id, R1, R2), restore R1..R10.
                for (k, r) in [(16, 1u32), (32, 3), (48, 5), (64, 7), (80, 9)] {
                    e.push(stp_off(r, r + 1, SP, k));
                }
                emit_imm(&mut e, 0, imm);
                emit_u64(&mut e, CALL_REG, helper as u64);
                e.push(blr(CALL_REG));
                for (k, r) in [(16, 1u32), (32, 3), (48, 5), (64, 7), (80, 9)] {
                    e.push(ldp_off(r, r + 1, SP, k));
                }
            }
            0x95 => {
                // EXIT: R0 is x0 -> return (popping the frame first if there is one)
                if has_call {
                    e.push(ldp_post(29, 30, SP, FRAME));
                }
                e.push(ret());
            }
            _ => return None,      // unsupported opcode
        }
        if e.overflow {
            return None;
        }
    }
    // Sentinel target for a fixup landing one past the end; also a terminal RET.
    bpf_start[n] = e.pos;
    if has_call {
        e.push(ldp_post(29, 30, SP, FRAME));
    }
    e.push(ret());
    if e.overflow {
        return None;
    }

    // Resolve forward jumps: delta (in instructions) = target_native - branch.
    for i in 0..nfix {
        let (brw, target) = fixups[i];
        let tgt = bpf_start[target.min(n)];
        let delta = tgt as i32 - brw as i32;
        e.patch(brw, patch_bcond(e.at(brw), delta));
    }

    // The icache is invalidated by physical address (PoU), so cleaning the frame
    // we wrote covers execution at the separate exec VA (same PA).
    crate::mmu::sync_instruction_cache(frame, e.pos * 4);

    // Publish the code RO+X at its own exec VA (each rule gets its own page).
    let code_va = publish_exec_page(frame);
    if code_va == 0 {
        return None;
    }
    Some(code_va)
}

// --- backend-selected code-page allocation (W^X) -----------------------------
// CM5 metal uses the mmu_cm5 runtime pool + its GB6 EL1 RO+X code window; QEMU
// uses the `Mmu` HAL reserve + a fresh high exec VA per rule.

#[cfg(feature = "cm5")]
fn acquire_code_frame() -> usize {
    // B-9: allocate from the sealed JIT pool (per-page GB0 alias, sealable RO).
    crate::mmu_cm5::jit_alloc_frame()
}
#[cfg(not(feature = "cm5"))]
fn acquire_code_frame() -> usize {
    crate::mmu::reserve_region(4096)
}

#[cfg(feature = "cm5")]
fn publish_exec_page(frame: usize) -> usize {
    // B-9: seal the writable GB0 identity alias RO before exposing RO+X, so no
    // CPU mapping of the executable code is writable (device DMA is not covered).
    crate::mmu_cm5::jit_seal(frame);
    crate::mmu_cm5::map_kernel_code_page(frame)
}
#[cfg(not(feature = "cm5"))]
fn publish_exec_page(frame: usize) -> usize {
    let slot = JIT_SLOT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let code_va: usize = 0xD100_0000 + slot * 0x10000;
    if crate::Mmu.map_code_page(code_va, frame) {
        code_va
    } else {
        0
    }
}

#[cfg(not(feature = "cm5"))]
static JIT_SLOT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
