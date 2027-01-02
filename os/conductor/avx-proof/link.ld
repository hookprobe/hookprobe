/* QEMU `pc`: RAM from 0; the ELF is loaded at its link address and entered through its PVH note. */
ENTRY(_start)
PHDRS { all PT_LOAD; note PT_NOTE; }
SECTIONS {
  . = 0x200000;
  .note   : { KEEP(*(.note.pvh)) } :all :note
  .text   : ALIGN(16) { KEEP(*(.text.boot)) *(.text .text.*) } :all
  .rodata : ALIGN(64) { *(.rodata .rodata.*) } :all
  .data   : ALIGN(4096) { *(.data .data.*) } :all
  .bss    : ALIGN(4096) { *(.bss .bss.*) *(COMMON) } :all
  . = ALIGN(64);
  . += 0x40000;
  __stack_top = .;
  /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note.gnu*) *(.got .got.*) }
}
