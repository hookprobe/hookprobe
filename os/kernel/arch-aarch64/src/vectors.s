// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// HookProbe microkernel — EL1 exception vector table (P0 + P1 IRQ path).
// AArch64 layout: 2 KiB-aligned base, 16 entries, each 0x80 (128) bytes apart,
// in 4 groups of 4 (Sync, IRQ, FIQ, SError) x (SP0, SPx, LowerA64, LowerA32).
// IRQ-from-current-EL (slot 5) does a full context save/switch/restore for the
// preemptive scheduler; every other slot reports and exits (P0 policy).

.section .text

.macro VTENTRY idx
    .align 7                 // 0x80-byte slot
    mov     x0, #\idx
    b       __exception_common
.endm

    .align 11                // 2 KiB alignment for VBAR_EL1
.global __vectors
__vectors:
    VTENTRY 0                // Sync   / Current EL, SP0
    VTENTRY 1                // IRQ    / Current EL, SP0
    VTENTRY 2                // FIQ    / Current EL, SP0
    VTENTRY 3                // SError / Current EL, SP0
    // ---- Sync / Current EL, SPx (slot 4) ----
    .align 7
.ifdef HEQK_C2B
    b       sync_cur_c2b             // C2b bench: the one scoped probe fixup, else the fatal path below
.else
    mov     x0, #4
    b       __exception_common
.endif
    // ---- IRQ / Current EL, SPx (slot 5): the scheduler tick path ----
    .align 7
    b       irq_entry
    VTENTRY 6                // FIQ    / Current EL, SPx
    VTENTRY 7                // SError / Current EL, SPx
    // ---- Sync / Lower EL AArch64 (slot 8): EL0 syscalls + fault containment ----
    .align 7
    b       lower_sync_entry
    // ---- IRQ / Lower EL AArch64 (slot 9): EL0 preemption -> scheduler ----
    .align 7
    b       irq_entry                // timer IRQ while at EL0 -> save frame + reschedule
    VTENTRY 10               // FIQ    / Lower EL, AArch64
    VTENTRY 11               // SError / Lower EL, AArch64
    VTENTRY 12               // Sync   / Lower EL, AArch32
    VTENTRY 13               // IRQ    / Lower EL, AArch32
    VTENTRY 14               // FIQ    / Lower EL, AArch32
    VTENTRY 15               // SError / Lower EL, AArch32

// ---------------------------------------------------------------------------
// IRQ entry: save the full trap frame (34 words) on the current stack, call
// handle_irq(sp)->new_sp (defined in the kernel crate), switch to new_sp,
// restore, and eret. Frame layout matches arch-aarch64/src/thread.rs.
// ---------------------------------------------------------------------------
irq_entry:
    sub     sp,  sp,  #272
    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    mrs     x9,  elr_el1
    mrs     x10, spsr_el1
    stp     x30, x9,  [sp, #240]     // x30, ELR_EL1
    str     x10,      [sp, #256]     // SPSR_EL1
    mrs     x11, sp_el0
    str     x11,      [sp, #264]     // SP_EL0 (EL0 threads; harmless for EL1)

    mov     x0,  sp
    bl      handle_irq               // returns next thread's sp in x0
    mov     sp,  x0

    ldr     x11,      [sp, #264]
    msr     sp_el0,   x11            // SP_EL0 of the thread we're resuming
    ldr     x10,      [sp, #256]
    ldp     x30, x9,  [sp, #240]
    msr     elr_el1,  x9
    msr     spsr_el1, x10
    ldp     x0,  x1,  [sp, #0]
    ldp     x2,  x3,  [sp, #16]
    ldp     x4,  x5,  [sp, #32]
    ldp     x6,  x7,  [sp, #48]
    ldp     x8,  x9,  [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    add     sp,  sp,  #272
    eret

// ---------------------------------------------------------------------------
// Sync from EL0: save the trap frame, call handle_lower_sync(frame). For an SVC
// it services the syscall and returns here -> restore + eret back to EL0. For a
// fault it calls resume_kernel() (never returns), containing the user fault.
// ---------------------------------------------------------------------------
lower_sync_entry:
    sub     sp,  sp,  #272
    stp     x0,  x1,  [sp, #0]
    stp     x2,  x3,  [sp, #16]
    stp     x4,  x5,  [sp, #32]
    stp     x6,  x7,  [sp, #48]
    stp     x8,  x9,  [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    mrs     x9,  elr_el1
    mrs     x10, spsr_el1
    stp     x30, x9,  [sp, #240]
    str     x10,      [sp, #256]
    mrs     x11, sp_el0
    str     x11,      [sp, #264]     // SP_EL0

    mov     x0,  sp
    bl      handle_lower_sync        // returns the sp to eret from: frame (SVC, in
    mov     sp,  x0                  // place) or next thread's sp (fault-reschedule).
                                     // A cooperative-EL0 fault calls resume_kernel (no return).
    ldr     x11,      [sp, #264]
    msr     sp_el0,   x11            // SP_EL0 of the context we're eret'ing to
    ldr     x10,      [sp, #256]
    ldp     x30, x9,  [sp, #240]
    msr     elr_el1,  x9
    msr     spsr_el1, x10
    ldp     x0,  x1,  [sp, #0]
    ldp     x2,  x3,  [sp, #16]
    ldp     x4,  x5,  [sp, #32]
    ldp     x6,  x7,  [sp, #48]
    ldp     x8,  x9,  [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    add     sp,  sp,  #272
    eret

.ifdef HEQK_C2B
// P4 / design note C2b (bench `smpengine` only). A core-0 write to the PUBLISHED model window must be a permission
// fault. The gate proves it with ONE store at `__model_ro_probe_pc`; this is the only kernel fault that returns:
// ELR == that PC, EC = data abort from the current EL (0x25), DFSC = permission fault (0x0c..0x0f), FAR == the address
// the gate armed in `MODEL_RO_PROBE_FAR` (non-zero). Anything else, including any other write to the window, takes
// the normal fatal path. On a match: skip the store, x0 = 1 ("faulted"), eret.
// No push here: this path also runs when the stack itself is what failed. x16 / x17 are free to use: at the probe they
// are call-clobbered, and the fatal path does not report them.
sync_cur_c2b:
    mrs     x16, elr_el1
    adrp    x17, __model_ro_probe_pc
    add     x17, x17, :lo12:__model_ro_probe_pc
    cmp     x16, x17
    b.ne    1f
    mrs     x16, esr_el1
    ubfx    x17, x16, #26, #6
    cmp     x17, #0x25
    b.ne    1f
    and     x17, x16, #0x3f
    sub     x17, x17, #0x0c
    cmp     x17, #3
    b.hi    1f
    adrp    x17, MODEL_RO_PROBE_FAR
    add     x17, x17, :lo12:MODEL_RO_PROBE_FAR
    ldr     x17, [x17]
    cbz     x17, 1f
    mrs     x16, far_el1
    cmp     x16, x17
    b.ne    1f
    mrs     x16, elr_el1
    add     x16, x16, #4
    msr     elr_el1, x16
    mov     x0, #1
    eret
1:  mov     x0, #4
    b       __exception_common

// u64 __model_ro_probe(u64 addr, u64 val): one store of `val` to `addr`. Returns 0 if the store happened, 1 if it
// took the scoped permission fault above (and was skipped).
.global __model_ro_probe
__model_ro_probe:
    mov     x2, x0
    mov     x0, #0
.global __model_ro_probe_pc
__model_ro_probe_pc:
    str     x1, [x2]
    ret
.endif

__exception_common:
    // x0 already holds the vector index. The stack may be the very thing that failed (its guard page is not mapped):
    // move to the fatal stack before anything is pushed. Core 0 only; the workers have their own vectors.
    adrp    x4, __fatal_stack_top
    add     x4, x4, :lo12:__fatal_stack_top
    msr     spsel, #1
    mov     sp, x4
    // Pass syndrome/fault registers.
    mrs     x1, esr_el1
    mrs     x2, elr_el1
    mrs     x3, far_el1
    bl      rust_exception
0:  wfe
    b       0b

// The stack of the fatal path (core 0): never used in normal operation, so its depth is known.
.section .bss.fatal_stack, "aw", %nobits
    .balign 16
__fatal_stack:
    .skip   32768
.global __fatal_stack_top
__fatal_stack_top:
.section .text
