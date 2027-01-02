/* SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
   Linked at 0; everything, .bss and stack included, lies in the 2 MiB that the Image header names. */
ENTRY(_image_header)
SECTIONS {
  . = 0;
  .text        : { KEEP(*(.text.boot)) *(.text .text.*) }
  .rodata      : ALIGN(16) { *(.rodata .rodata.*) }
  .data.rel.ro : ALIGN(16) { *(.data.rel.ro .data.rel.ro.*) }
  .got         : ALIGN(16) { *(.got .got.*) }
  .data        : ALIGN(16) { *(.data .data.*) }
  .rela.dyn    : ALIGN(16) { __rela_start = .; *(.rela .rela.*) __rela_end = .; }
  .dynamic     : ALIGN(16) { *(.dynamic) }
  .dynsym      : ALIGN(16) { *(.dynsym) }
  .dynstr      : { *(.dynstr) }
  .hash        : ALIGN(16) { *(.hash) }
  .gnu.hash    : ALIGN(16) { *(.gnu.hash) }
  .bss (NOLOAD) : ALIGN(4096) { __bss_start = .; *(.bss .bss.*) *(COMMON) . = ALIGN(16); __bss_end = .; }
  . = ALIGN(16);
  . += 0x40000;
  __stack_top = .;
  _end = .;
  /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame .eh_frame_hdr) *(.interp) }
}
ASSERT(_end <= 0x200000, "larger than the Image header says")
