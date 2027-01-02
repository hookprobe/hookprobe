// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Entry after U-Boot's `booti` (x0 = device tree), at EL2 or EL1. The header, the relocations and the vectors are those of
//! os/kernel/m5probe. New here: the MMU is on, because the file system and the caches need normal memory.
//!
//! The map is one to one: 0 to 1 GiB device memory (all registers of the RK3576 and of QEMU `virt`), 1 to 2 GiB normal memory
//! without its first 2 MiB (the M5's firmware lives there), and the 1 GiB at 256 GiB as device memory (QEMU's PCIe
//! configuration space; nothing touches it on the M5). Everything else is not mapped: an access there stops the program.
core::arch::global_asm!(
    r#"
.section .text.boot, "ax"
.global _image_header
_image_header:
    b       _start
    .long   0
    .quad   0
    .quad   0x200000            // footprint, as in link.ld
    .quad   0xa                 // little-endian, 4K pages, anywhere
    .quad   0
    .quad   0
    .quad   0
    .long   0x644d5241          // "ARM\x64"
    .long   0

.global _start
_start:
    mov     x19, x0
    msr     daifset, #0xf
    mrs     x2, mpidr_el1       // only the boot core runs
    mov     x3, #0xffffff
    movk    x3, #0xff, lsl #32
    and     x2, x2, x3
    cbnz    x2, park

    // relocations: base = where this image is (linked at 0)
    adr     x20, _image_header
    adrp    x4, __rela_start
    add     x4, x4, :lo12:__rela_start
    adrp    x5, __rela_end
    add     x5, x5, :lo12:__rela_end
1:  cmp     x4, x5
    b.hs    2f
    ldp     x6, x7, [x4], #16
    ldr     x8, [x4], #8
    and     x7, x7, #0xffffffff
    cmp     x7, #1027           // R_AARCH64_RELATIVE
    b.ne    park
    add     x8, x8, x20
    str     x8, [x20, x6]
    b       1b
2:  adrp    x0, __stack_top
    add     x0, x0, :lo12:__stack_top
    mov     sp, x0
    adrp    x0, __bss_start
    add     x0, x0, :lo12:__bss_start
    adrp    x1, __bss_end
    add     x1, x1, :lo12:__bss_end
3:  cmp     x0, x1
    b.hs    4f
    stp     xzr, xzr, [x0], #16
    b       3b
4:
    // ---- the device tree, copied in while every address can still be read: U-Boot may have put it beyond the map ----
    cbz     x19, 41f
    tst     x19, #7
    b.ne    41f
    ldr     w2, [x19]
    rev     w2, w2
    mov     w3, #0xfeed
    movk    w3, #0xd00d, lsl #16
    cmp     w2, w3
    b.ne    41f
    ldr     w2, [x19, #4]       // its size
    rev     w2, w2
    mov     w3, #0x80000        // the machine's name is at the start: a longer one (QEMU pads to 1 MiB) is cut off here
    cmp     w2, w3
    csel    w2, w2, w3, lo
    adrp    x3, tree
    add     x4, x3, x2
40: ldr     x5, [x19], #8
    str     x5, [x3], #8
    cmp     x3, x4
    b.lo    40b
41:
    // ---- the map ----
    mrs     x21, CurrentEL
    lsr     x21, x21, #2
    mov     x9, #0x701          // normal: block, access flag, inner shareable
    movk    x9, #0, lsl #16
    orr     x9, x9, #0x4        // attribute 1
    mov     x10, #0x401         // device: block, access flag, attribute 0
    movk    x10, #0x40, lsl #48 // never run code from it
    cmp     x21, #2
    b.ne    5f
    orr     x9, x9, #0x40       // at EL2 this bit has to be 1
    orr     x10, x10, #0x40
5:  adrp    x0, l1_table
    str     x10, [x0]
    adrp    x1, l2_table
    orr     x2, x1, #3
    str     x2, [x0, #8]
    mov     x2, #0x4000000000   // 256 GiB
    orr     x2, x2, x10
    str     x2, [x0, #2048]
    mov     x3, #0x40000000
    mov     x4, #1              // the first 2 MiB stay out
6:  add     x5, x3, x4, lsl #21
    orr     x5, x5, x9
    str     x5, [x1, x4, lsl #3]
    add     x4, x4, #1
    cmp     x4, #512
    b.lo    6b
    // what was written above went to memory: no older line of it may be in a cache
    mov     x4, x20
    mov     x5, #0x200000
    add     x5, x5, x20
7:  dc      ivac, x4
    add     x4, x4, #64
    cmp     x4, x5
    b.lo    7b
    dsb     sy
    mov     x2, #0xff00         // attribute 0 device, 1 write-back
    adrp    x3, vectors
    add     x3, x3, :lo12:vectors
    cmp     x21, #2
    b.ne    8f
    msr     vbar_el2, x3
    msr     mair_el2, x2
    ldr     x2, =0x80823519     // 39-bit, write-back walks, inner shareable, 4K, 40-bit physical
    msr     tcr_el2, x2
    msr     ttbr0_el2, x0
    isb
    tlbi    alle2
    ic      iallu
    dsb     sy
    isb
    mrs     x1, sctlr_el2
    mov     x2, #0x1005         // MMU, data and instruction cache
    orr     x1, x1, x2
    bic     x1, x1, #2          // unaligned access is allowed
    bic     x1, x1, #0x80000    // writable memory may hold code
    msr     sctlr_el2, x1
    b       9f
8:  msr     vbar_el1, x3
    msr     mair_el1, x2
    ldr     x2, =0x200803519
    msr     tcr_el1, x2
    msr     ttbr0_el1, x0
    isb
    tlbi    vmalle1
    ic      iallu
    dsb     sy
    isb
    mrs     x1, sctlr_el1
    mov     x2, #0x1005
    orr     x1, x1, x2
    bic     x1, x1, #2
    bic     x1, x1, #0x80000
    msr     sctlr_el1, x1
9:  isb
    adrp    x0, tree
    bl      main
park:
    wfe
    b       park

.macro VSLOT
    .balign 0x80
    b       fault
.endm
    .balign 0x800
vectors:
    .rept 16
    VSLOT
    .endr
fault:
    mrs     x2, CurrentEL
    cmp     x2, #8
    b.ne    1f
    mrs     x0, esr_el2
    mrs     x1, far_el2
    mrs     x2, elr_el2
    b       2f
1:  mrs     x0, esr_el1
    mrs     x1, far_el1
    mrs     x2, elr_el1
2:  sub     x2, x2, x20
    bl      stopped
    b       park

.section .bss.tables, "aw", %nobits
.balign 4096
l1_table: .space 4096
l2_table: .space 4096
tree:     .space 0x80000       // zeros if there was none that can be used
"#
);
