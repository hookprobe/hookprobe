/* el0-apptest: the fixed place of every installed program (hal::appabi), one PT_LOAD per flag set (W^X). */
ENTRY(_start)
SECTIONS {
  . = 0x140000000;
  .text   : ALIGN(0x1000) { *(.text .text.*) }
  . = ALIGN(0x1000);
  .rodata : ALIGN(0x1000) { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .data   : ALIGN(0x1000) { *(.data .data.*) }
  .bss    : ALIGN(0x1000) { *(.bss .bss.*) *(COMMON) }
  ASSERT(. <= 0x140000000 + 0x100000, "the program is larger than hal::appabi::IMAGE_MAX")
  /DISCARD/ : { *(.eh_frame*) *(.eh_frame_hdr) *(.comment) *(.note*) *(.ARM.*) }
}
