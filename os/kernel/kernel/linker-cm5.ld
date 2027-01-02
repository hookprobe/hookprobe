/* HEQK Core image layout for Raspberry Pi CM5 / BCM2712.
   The Pi firmware relocates arm64 kernels to 0x200000 (observed live 2026-07-21) (RAM base = 0x0) and
   enters at EL2 with x0 = DTB. Same structure as the QEMU script, different
   origin. Keeps the boot stub first; reserves a 512 KiB stack after .bss. */
ENTRY(_start)

SECTIONS
{
    . = 0x200000;
    __text_start = .;            /* page-aligned (2 MiB origin): W^X maps [__text_start,__text_end) RO+X */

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
        . = ALIGN(0x200000);     /* each NIC's DMA rings alone in 2 MiB: its PCIe inbound window covers them and no more */
        *(.bss.dma.gem)
        . = ALIGN(0x200000);
        *(.bss.dma.rtl)
        . = ALIGN(0x200000);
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
    . = . + 0x80000;             /* 512 KiB boot stack */
    __stack_top = .;

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) }
}
