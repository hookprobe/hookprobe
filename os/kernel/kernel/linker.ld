/* HookProbe microkernel image layout for QEMU `virt` (RAM base 0x4000_0000;
   `-kernel` loads at 0x4008_0000). Keeps the boot stub first, reserves a
   2 MiB stack after .bss, and exports the symbols boot.s needs. */
ENTRY(_start)

SECTIONS
{
    . = 0x42000000;            /* research/m5-shaped-qemu: U-Boot's kernel_addr_r on the NanoPi M5 */
    __text_start = .;            /* page-aligned: W^X maps [__text_start,__text_end) RO+X */

    .text : {
        KEEP(*(.text.boot))      /* _start must lead the image */
        *(.text .text.*)
    }

    . = ALIGN(4096);
    __text_end = .;              /* everything past here is RW+PXN (no W^X violation) */

    .rodata : { *(.rodata .rodata.*) }

    . = ALIGN(4096);
    __rodata_end = .;            /* ADR 0060 S1b: worker tables map [__text_end,__rodata_end) read-only */
    .data   : { *(.data .data.*) }

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(0x200000);
    __guard_bottom = .;          /* 2 MiB that no page table maps: a stack that grows too far faults here */
    __fatal_stack_top = __guard_bottom + 0x108000; /* in the middle of it the 32 KiB for the crash report (bootstack.rs), nothing mapped below or above */
    . = . + 0x200000;
    __stack_bottom = .;          /* bootstack.rs: painted at boot, canary + high-water mark */
    . = . + 0x200000;             /* 2 MiB boot stack (QEMU: the self-test frames; [P-bootstack] gates the high-water mark) */
    __stack_top = .;
    __m5_image_size = . - 0x42000000;
    __m5_text_offset = 0x2000000;

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) }
}
