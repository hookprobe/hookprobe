/* el0-harness link map, QEMU layout: base = hal::conductorabi::BASE_QEMU (assigned by the kernel session,
 * 2026-11-30). Position-fixed ET_EXEC; one PT_LOAD per flag set (W^X), like os/kernel/el0-*. CM5: link-cm5.ld. */
ENTRY(_start)
SECTIONS {
  . = 0xBE800000;
  .text   : ALIGN(0x1000) { *(.text .text.*) }
  . = ALIGN(0x1000);
  .rodata : ALIGN(0x1000) { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .data   : ALIGN(0x1000) { *(.data .data.*) }
  .bss    : ALIGN(0x1000) { *(.bss .bss.*) *(COMMON) }
  /DISCARD/ : { *(.eh_frame*) *(.eh_frame_hdr) *(.comment) *(.note*) *(.ARM.*) }
}
