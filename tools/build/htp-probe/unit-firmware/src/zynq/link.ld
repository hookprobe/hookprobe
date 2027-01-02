/* SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 */
/* The bench program in QEMU's memory. 256 KiB of stack, so that what is used can be seen. */
ENTRY(_start)
SECTIONS {
  . = 0x00100000;
  __text_start = .;
  .text : { KEEP(*(.text.start)) *(.text .text.*) }
  __text_end = .;
  .rodata : { *(.rodata .rodata.*) }
  . = ALIGN(4);
  __rodata_end = .;
  .data : { *(.data .data.*) . = ALIGN(4); }
  __data_end = .;
  .bss (NOLOAD) : { __bss_start = .; *(.bss .bss.*) *(COMMON) . = ALIGN(4); __bss_end = .; }
  .noinit (NOLOAD) : { *(.noinit) }
  .stack (NOLOAD) : ALIGN(8) { __stack_bottom = .; . += 256K; __stack_top = .; }
  /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.*) *(.eh_frame*) }
}
