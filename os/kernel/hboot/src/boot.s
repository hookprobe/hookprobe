// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// HBoot — HEQK boot manager, aarch64 entry stub (CM5/BCM2712).
// Carries the console doctrine proven during kernel bring-up (2026-07-21):
//   mask DAIF -> vectors (with resident hvc-reboot gate) -> own the console
//   (clk_uart from xosc, pinmux, PL011, READ-BACK after every programming
//   step — posted-PCIe-write races killed consoles without them) -> Rust.
// HBoot runs and STAYS at EL2: the kernel is launched at EL1 and reaches the
// PM reset only through `hvc #0` into our vector table.

.section .text.boot

// ---- ARM64 Linux Image header, byte-mimic of what the EEPROM boots -------
.global _image_header
_image_header:
    .long   0xfa405a4d          // "MZ" (harmless ccmp)
    b       _start
    .quad   0                   // text_offset
    .quad   0x400000            // image_size (HBoot slot + payload window)
    .quad   0xc                 // LE | 16K pages | anywhere
    .quad   0
    .quad   0
    .quad   0
    .long   0x644d5241          // "ARM\x64"
    .long   0

.global _start
_start:
    mov     x21, x0             // firmware DTB PA — stash before ANY clobber
    // Only the boot core runs HBoot. Cortex-A76 has MPIDR.MT=1: cores differ in Aff1 (0x000 / 0x100 / 0x200 / 0x300 on
    // BCM2712, T0 inventory MB23), so Aff0 alone is 0 on EVERY core. Compare Aff3..Aff0 (MPIDR[39:32] + [23:0]) with
    // the boot core's 0; latent today (TF-A holds secondaries until PSCI CPU_ON), required before ADR 0060 SMP.
    mrs     x2, mpidr_el1
    mov     x3, #0xffffff
    movk    x3, #0xff, lsl #32
    and     x2, x2, x3
    cbnz    x2, park

    msr     daifset, #0xf

    adr     x0, __hboot_vectors
    msr     vbar_el2, x0
    isb

    // ---- console bring-up with read-back discipline ----------------------
    movz    x8, #0x8000             // RP1 clocks @0x1C00018000
    movk    x8, #0x0001, lsl #16
    movk    x8, #0x001c, lsl #32
    mov     w10, #1
    str     w10, [x8, #0x58]        // CLK_UART_DIV_INT = 1
    ldr     w10, [x8, #0x58]        // read-back (posted-write fence)
    movz    w10, #0x0840            // ENABLE | AUXSRC=2 (xosc 50 MHz)
    str     w10, [x8, #0x54]
    ldr     w10, [x8, #0x54]

    movz    x8, #0x0074             // IO_BANK0 GPIO14_CTRL
    movk    x8, #0x000d, lsl #16
    movk    x8, #0x001c, lsl #32
    mov     w10, #4
    str     w10, [x8]
    ldr     w10, [x8]
    mov     w10, #4
    str     w10, [x8, #8]
    ldr     w10, [x8, #8]
    movz    x8, #0x003c             // PADS_BANK0 GPIO14
    movk    x8, #0x000f, lsl #16
    movk    x8, #0x001c, lsl #32
    ldr     w10, [x8]
    bic     w10, w10, #0x80
    orr     w10, w10, #0x40
    str     w10, [x8]
    ldr     w10, [x8]
    ldr     w10, [x8, #4]
    bic     w10, w10, #0x80
    orr     w10, w10, #0x40
    str     w10, [x8, #4]
    ldr     w10, [x8, #4]

    movz    x20, #0x0000            // PL011 @0x1C00030000
    movk    x20, #0x0003, lsl #16
    movk    x20, #0x001c, lsl #32
    str     wzr, [x20, #0x30]
    ldr     w10, [x20, #0x30]
    str     wzr, [x20, #0x2c]
    ldr     w10, [x20, #0x2c]
    mov     w10, #0x7ff
    str     w10, [x20, #0x44]
    mov     w10, #27
    str     w10, [x20, #0x24]
    ldr     w10, [x20, #0x24]
    mov     w10, #8
    str     w10, [x20, #0x28]
    ldr     w10, [x20, #0x28]
    mov     w10, #0x70
    str     w10, [x20, #0x2c]
    ldr     w10, [x20, #0x2c]
    mov     w10, #0x301
    str     w10, [x20, #0x30]
    ldr     w10, [x20, #0x30]

    // stack + bss, then Rust (still at EL2)
    adrp    x0, __stack_top
    add     x0, x0, #:lo12:__stack_top
    mov     sp, x0

    adrp    x0, __bss_start
    add     x0, x0, #:lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, #:lo12:__bss_end
1:  cmp     x0, x1
    b.hs    2f
    str     xzr, [x0], #8
    b       1b
2:
    mov     x0, x21                 // DTB PA (transitional; see stash note)
    bl      hboot_main
    b       park                    // hboot_main must not return

// Launch the verified kernel at EL1. x0 = entry PA, x1 = BootInfo PA.
// Exact register recipe proven by the kernel's own EL2->EL1 drop.
.global hboot_launch_el1
hboot_launch_el1:
    mov     x4, x0                  // entry
    mov     x5, x1                  // bootinfo
    mov     x0, #(1 << 31)          // HCR_EL2.RW = EL1 is AArch64
    orr     x0, x0, #(1 << 0)       // HCR_EL2.VM = enable stage-2 for EL1&0 (P7e)
    orr     x0, x0, #(1 << 19)      // HCR_EL2.TSC: EL1 `smc` traps HERE, never reaches EL3. Without it a compromised
                                    // EL1 could PSCI CPU_ON/CPU_SUSPEND itself back in at EL2 with no stage-2.
    msr     hcr_el2, x0
    isb                             // stage-2 now active for lower ELs
    // Let EL1 use the physical counter + timer without trapping to EL2:
    // CNTHCTL_EL2.EL1PCTEN(bit0) | EL1PCEN(bit1). Without this the kernel's
    // CNTP_* access (P7b timer) traps to EL2 and stalls.
    mrs     x0, cnthctl_el2
    orr     x0, x0, #0b11
    msr     cnthctl_el2, x0
    msr     cntvoff_el2, xzr        // zero virtual offset
    mov     x0, #0x3c5              // EL1h, DAIF masked
    msr     spsr_el2, x0
    movz    x0, #0xff00, lsl #16    // temp EL1 stack @0x00FF0000 (kernel
    msr     sp_el1, x0              // installs its own immediately)
    msr     elr_el2, x4
    mov     x0, x5                  // BootInfo -> kernel x0
    movz    x1, #0x4248             // HBOOT_ENTRY_MAGIC "HBOT" -> kernel x1
    movk    x1, #0x544f, lsl #16
    ic      iallu                   // fresh I-cache for relocated payload
    dsb     sy
    isb
    eret

// Clean full-SoC reset via the PM block @0x107D200000 (works from EL2).
.global reset_platform
reset_platform:
    movz    x9, #0x0000
    movk    x9, #0x7d20, lsl #16
    movk    x9, #0x0010, lsl #32
    movz    w12, #0x5a00, lsl #16
    ldr     w10, [x9, #0x20]
    movz    w11, #0x0555
    bic     w10, w10, w11
    orr     w10, w10, w12
    str     w10, [x9, #0x20]
    movz    w10, #10
    orr     w10, w10, w12
    str     w10, [x9, #0x24]
    ldr     w10, [x9, #0x1c]
    bic     w10, w10, #0x30
    orr     w10, w10, #0x20
    orr     w10, w10, w12
    str     w10, [x9, #0x1c]
1:  wfe
    b       1b

.global park
park:
    wfe
    b       park

// Resident EL2 vectors: `hvc #0` from EL1 = reboot request; EL1 fault = '?'
// then reset; EL2-local faults = '!' then park.
.macro HB_VEC
    .balign 0x80
    movz    x9, #0x0000
    movk    x9, #0x0003, lsl #16
    movk    x9, #0x001c, lsl #32
    mov     w11, #0x21              // '!'
81: ldr     w12, [x9, #0x18]
    tbnz    w12, #5, 81b
    strb    w11, [x9]
82: wfe
    b       82b
.endm

// Save EL1's GP regs (x9-x13) on the EL2 stack FIRST — before `mrs esr`
// clobbers x10 — so a CONTAINED fault (el1_blocked, which returns to EL1) leaves
// EL1 state intact. Reset paths (HVC/other-fault) don't return, so their
// unbalanced SP is irrelevant (the SoC resets). Nested hole-faults balance
// push/pop each time.
lower64_sync_gate:
    stp     x9,  x10, [sp, #-48]!
    stp     x11, x12, [sp, #16]
    str     x13,      [sp, #32]
    mrs     x10, esr_el2
    lsr     x11, x10, #26
    cmp     x11, #0x16              // HVC64 -> reboot (#0) or A/B confirm (#1)
    b.eq    hvc_dispatch
    cmp     x11, #0x17              // SMC64 from EL1 (trapped by HCR_EL2.TSC) -> refused, contained
    b.eq    el1_smc_refuse
    cmp     x11, #0x24              // Data Abort from EL1 -> maybe isolation trap
    b.eq    el1_blocked
    movz    x9, #0x0000
    movk    x9, #0x0003, lsl #16
    movk    x9, #0x001c, lsl #32
    mov     w11, #0x3f              // '?' = other EL1 fault; fail-closed reset
91: ldr     w12, [x9, #0x18]
    tbnz    w12, #5, 91b
    strb    w11, [x9]
    b       reset_platform

// P7e: EL1 data abort. FAIL-CLOSED by default: only a fault whose FAR is inside
// the protected HBoot region [0x200000,0x800000) is a "blocked-from-EL2" event
// we contain (mark 'X', skip the faulting instruction, restore regs, return to
// EL1). ANY other EL1 data abort is a real kernel fault -> reset, as before P7e.
el1_blocked:
    mrs     x10, far_el2            // (x9-x13 already saved by lower64_sync_gate)
    // SEC-2: a stray EL1 access to the CARVED VC-mailbox page
    // [0x10_7C01_3000, 0x10_7C01_4000) -> contain it (mark 'V', skip the faulting
    // instruction, return). EL1 must use `hvc #2`; a compromised kernel probing the
    // OTP mailbox directly gets its load SKIPPED (no secret, no DoS-by-reset).
    movz    x13, #0x3000
    movk    x13, #0x7c01, lsl #16
    movk    x13, #0x0010, lsl #32   // 0x10_7C01_3000 = mailbox page base
    cmp     x10, x13
    b.lo    el1_hole_check          // FAR < page base -> not the mailbox page
    movz    x13, #0x4000
    movk    x13, #0x7c01, lsl #16
    movk    x13, #0x0010, lsl #32   // 0x10_7C01_4000 = mailbox page end
    cmp     x10, x13
    b.lo    el1_mbox_contain        // base <= FAR < end -> contain
el1_hole_check:
    movz    x13, #0x0020, lsl #16   // 0x00200000 = HOLE_LO
    cmp     x10, x13
    b.lo    el1_blk_reset           // FAR < 0x200000 -> not the EL2 region
    movz    x13, #0x0080, lsl #16   // 0x00800000 = HOLE_HI
    cmp     x10, x13
    b.hs    el1_blk_reset           // FAR >= 0x800000 -> not the EL2 region
    movz    x9, #0x0000
    movk    x9, #0x0003, lsl #16
    movk    x9, #0x001c, lsl #32
    mov     w11, #0x58              // 'X' = EL1 blocked from HBoot EL2 region
92: ldr     w12, [x9, #0x18]
    tbnz    w12, #5, 92b
    strb    w11, [x9]
    mrs     x10, elr_el2
    add     x10, x10, #4            // skip the faulting load
    msr     elr_el2, x10
    ldr     x13,      [sp, #32]     // restore EL1's registers + return
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// SEC-2: EL1 touched the carved VC-mailbox page. Same containment as the HBoot hole,
// with a distinct 'V' marker: emit 'V', skip the faulting instruction (ELR+=4 — the
// load never completes, so the destination register keeps its prior value), return.
el1_mbox_contain:
    movz    x9, #0x0000
    movk    x9, #0x0003, lsl #16
    movk    x9, #0x001c, lsl #32
    mov     w11, #0x56              // 'V' = EL1 blocked from the carved VC-mailbox page
96: ldr     w12, [x9, #0x18]
    tbnz    w12, #5, 96b
    strb    w11, [x9]
    mrs     x10, elr_el2
    add     x10, x10, #4            // skip the faulting mailbox access
    msr     elr_el2, x10
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// FAR outside the protected region -> real EL1 fault. Restore SP + fail-closed.
el1_blk_reset:
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    b       el1_fault_reset

// Any EL1 data abort OUTSIDE the protected region -> fail-closed reset.
el1_fault_reset:
    movz    x9, #0x0000
    movk    x9, #0x0003, lsl #16
    movk    x9, #0x001c, lsl #32
    mov     w11, #0x3f              // '?' = EL1 fault; reset
93: ldr     w12, [x9, #0x18]
    tbnz    w12, #5, 93b
    strb    w11, [x9]
    b       reset_platform

// HVC64 from EL1. ISS (ESR_EL2[15:0], still in x10) = the hvc immediate:
//   #1 = A/B boot confirm — disarm the trial watchdog + return to EL1 (commit).
//   anything else (#0) = reboot request -> full SoC reset (unchanged).
hvc_dispatch:
    and     x12, x10, #0xffff       // ISS = hvc immediate
    // ADR 0060 S0b: the hvcs that call Rust (#2 mailbox, #3 watchdog, #4 CPU_ON) are the BOOT core's only. A
    // secondary runs at EL2 with the MMU off and no Rust state of its own; refuse with x0 = -1 and return.
    cmp     x12, #2
    b.lo    1f
    mrs     x11, mpidr_el1
    movz    x13, #0xffff
    movk    x13, #0x00ff, lsl #16
    movk    x13, #0x00ff, lsl #32   // 0xff_00ff_ffff = Aff3..Aff0
    tst     x11, x13
    b.ne    hvc_refuse_secondary
1:  cmp     x12, #1
    b.eq    hvc_confirm             // hvc #1 -> A/B boot confirm (below)
    cmp     x12, #2
    b.eq    hvc_mbox                // hvc #2 -> SEC-2 mailbox proxy (below)
    cmp     x12, #3
    b.eq    hvc_wdog                // hvc #3 -> runtime watchdog pet (below)
    cmp     x12, #4
    b.eq    hvc_cpu_on              // hvc #4 -> start a secondary core through HBoot (ADR 0060 S0b)
    b       reset_platform          // hvc #0 (or other) -> reboot
hvc_confirm:
    // hvc #1 — disarm the PM watchdog: RSTC &= ~WRCFG, keep password.
    movz    x9, #0x0000
    movk    x9, #0x7d20, lsl #16
    movk    x9, #0x0010, lsl #32
    movz    w12, #0x5a00, lsl #16
    ldr     w10, [x9, #0x1c]
    bic     w10, w10, #0x30
    orr     w10, w10, w12
    str     w10, [x9, #0x1c]
    // Emit 'C' (A/B boot committed) on the RP1 UART @0x1C00030000.
    movz    x9, #0x0000
    movk    x9, #0x0003, lsl #16
    movk    x9, #0x001c, lsl #32
    mov     w11, #0x43              // 'C'
94: ldr     w12, [x9, #0x18]
    tbnz    w12, #5, 94b
    strb    w11, [x9]
    // Restore EL1's x9-x13 (saved at gate entry) and return past the hvc.
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// SEC-2 — hvc #2: the mailbox PROXY. EL1 passes its property-buffer PA in x0 and the word
// count in x1 (x0-x8 are untouched by the gate, which saved only x9-x13). Call the Rust
// whitelist+transact helper (returns the result in x0), then restore x9-x13 and return to
// EL1. `bl` clobbers x30 and x0-x18 per AAPCS — the EL1 caller's `hvc #2` asm declares those
// clobbered, so nothing EL1 relies on is lost. The EL2 stack (gate pushed 48 B) backs the call.
hvc_mbox:
    bl      hboot_hvc_mbox          // x0 = pa, x1 = nwords  ->  x0 = result (0 = ok)
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// hvc #3: runtime watchdog pet. x0 = seconds (the Rust helper clamps to 4..=16). Same
// save/restore discipline as hvc #2 (the EL1 caller declares the AAPCS clobbers).
hvc_wdog:
    bl      hboot_hvc_wdog          // x0 = secs  ->  x0 = seconds armed
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// hvc #4: start a secondary (smp.rs `hboot_hvc_cpu_on`). x0 = target MPIDR, x1 = EL1 entry PA, x2 = context PA ->
// x0 = 0 / PSCI error / -(100 + refusal). Same save/restore discipline as hvc #2.
hvc_cpu_on:
    bl      hboot_hvc_cpu_on
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// An EL1 `smc` (HCR_EL2.TSC). The kernel never issues one; refuse it as SMCCC NOT_SUPPORTED (x0 = -1) and return
// PAST it (the preferred return address of a trapped SMC is the SMC itself).
el1_smc_refuse:
    mrs     x10, elr_el2
    add     x10, x10, #4
    msr     elr_el2, x10
    movn    x0, #0
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

hvc_refuse_secondary:
    movn    x0, #0                  // x0 = -1
    ldr     x13,      [sp, #32]
    ldp     x11, x12, [sp, #16]
    ldp     x9,  x10, [sp], #48
    eret

// ADR 0060 S0b — a secondary's first instructions (PSCI CPU_ON entry from EL3: EL2h, MMU + caches off, x0 = the slot
// index HBoot passed as the context id). Gives the core the boot core's EL2 world, then erets to the kernel at EL1:
// HBoot's vectors, its own EL2 stack (inside HBoot's hidden region), the SAME VTCR/VTTBR (one stage-2), the boot
// core's CPTR_EL2, HCR = RW | VM, EL1 physical timer access, CNTVOFF = 0, and VPIDR/VMPIDR = the real MIDR/MPIDR.
// Layout of HBOOT_SMP (smp.rs): vtcr 0, vttbr 8, cptr 16, slots at 32, 32 B each: entry 0, ctx 8, sp 16, used 24.
.global hboot_secondary_entry
hboot_secondary_entry:
    msr     daifset, #0xf
    movz    x9, #0x0830
    movk    x9, #0x30c5, lsl #16    // SCTLR_EL2 RES1 only: MMU, caches, alignment checks off; little-endian
    msr     sctlr_el2, x9
    isb
    cmp     x0, #7                  // SLOTS (smp.rs asserts this and the layout at compile time)
    b.hs    park
    adrp    x9, HBOOT_SMP
    add     x9, x9, #:lo12:HBOOT_SMP
    add     x10, x9, x0, lsl #5     // slot = HBOOT_SMP + 32 + index * 32
    add     x10, x10, #32
    ldr     x11, [x10, #24]         // used
    cbz     x11, park               // a slot HBoot did not fill: never run from it
    ldr     x11, [x10, #0]          // EL1 entry
    ldr     x12, [x10, #8]          // context
    ldr     x13, [x10, #16]         // EL2 stack top
    mov     sp, x13
    adr     x14, __hboot_vectors
    msr     vbar_el2, x14
    ldr     x14, [x9, #16]
    msr     cptr_el2, x14
    mrs     x14, midr_el1
    msr     vpidr_el2, x14
    mrs     x14, mpidr_el1
    msr     vmpidr_el2, x14
    ldr     x14, [x9, #0]
    msr     vtcr_el2, x14
    ldr     x14, [x9, #8]
    cbz     x14, park               // no stage-2 recorded: never enter EL1 without it
    msr     vttbr_el2, x14
    isb
    tlbi    vmalls12e1              // nothing stale for this VMID on this core
    dsb     nsh
    mov     x14, #(1 << 31)         // HCR_EL2.RW
    orr     x14, x14, #(1 << 0)     // HCR_EL2.VM: stage-2 on, as on the boot core
    orr     x14, x14, #(1 << 19)    // HCR_EL2.TSC: EL1 `smc` traps to HBoot, as on the boot core
    msr     hcr_el2, x14
    mrs     x14, cnthctl_el2
    orr     x14, x14, #0b11         // EL1PCTEN | EL1PCEN
    msr     cnthctl_el2, x14
    msr     cntvoff_el2, xzr
    isb
    mrs     x1, vttbr_el2           // evidence for the kernel: the stage-2 this core runs under
    mrs     x2, hcr_el2
    mov     x14, #0x3c5             // EL1h, DAIF masked
    msr     spsr_el2, x14
    msr     elr_el2, x11
    mov     x0, x12
    mov     x3, xzr                 // leave EL1 nothing of HBoot's but x0 (context) and x1/x2 (evidence)
    mov     x9, xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    ic      iallu
    dsb     sy
    isb
    eret

    .balign 0x800
.global __hboot_vectors
__hboot_vectors:
    HB_VEC                          // 0x000 sync  SP0
    HB_VEC                          // 0x080 irq   SP0
    HB_VEC                          // 0x100 fiq   SP0
    HB_VEC                          // 0x180 serr  SP0
    HB_VEC                          // 0x200 sync  SPx
    HB_VEC                          // 0x280 irq   SPx
    HB_VEC                          // 0x300 fiq   SPx
    HB_VEC                          // 0x380 serr  SPx
    .balign 0x80                    // 0x400 sync  lower64 -> the gate
    b       lower64_sync_gate
    HB_VEC                          // 0x480 irq   lower64
    HB_VEC                          // 0x500 fiq   lower64
    HB_VEC                          // 0x580 serr  lower64
    HB_VEC                          // 0x600 sync  lower32
    HB_VEC                          // 0x680 irq   lower32
    HB_VEC                          // 0x700 fiq   lower32
    HB_VEC                          // 0x780 serr  lower32
