/* el0-graph link map, QEMU, PROPOSED base: no other el0 server's window is known to reach 0xB600_0000 (el0-stor is at 0xB400_0000 with a 2 MiB window). HomePods assigns the final base.
 * Position-fixed ET_EXEC; every PT_LOAD page-aligned; one PT_LOAD per flag set (W^X), like os/kernel/el0-*. */
ENTRY(_start)
SECTIONS {
  . = 0xB6000000;
  .text   : ALIGN(0x1000) { *(.text .text.*) }
  . = ALIGN(0x1000);
  .rodata : ALIGN(0x1000) { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .data   : ALIGN(0x1000) { *(.data .data.*) }
  .bss    : ALIGN(0x1000) { *(.bss .bss.*) *(COMMON) }
  /DISCARD/ : { *(.eh_frame*) *(.eh_frame_hdr) *(.comment) *(.note*) *(.ARM.*) }
}
