/* el0-harness link map, CM5 layout: base = hal::conductorabi::BASE_CM5 (the free gap of the GB5 user window
 * between el0-neuro and el0-hsh; assigned by the kernel session, 2026-11-30). Position-fixed ET_EXEC; one PT_LOAD
 * per flag set (W^X), like os/kernel/el0-*. Selected by the `cm5` feature (build.rs). */
ENTRY(_start)
SECTIONS {
  . = 0x140290000;
  .text   : ALIGN(0x1000) { *(.text .text.*) }
  . = ALIGN(0x1000);
  .rodata : ALIGN(0x1000) { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .data   : ALIGN(0x1000) { *(.data .data.*) }
  .bss    : ALIGN(0x1000) { *(.bss .bss.*) *(COMMON) }
  /* text + rodata + data + .bss must end inside IMAGE_MAX (0x4_0000, hal::conductorabi): the stack and the IO
   * page follow it. 0x2_0000 was silently overlapped by the 71 KiB .bss (2026-11-30). */
  ASSERT(. <= 0x140290000 + 0x40000, "el0-harness image overflows IMAGE_MAX")
  /DISCARD/ : { *(.eh_frame*) *(.eh_frame_hdr) *(.comment) *(.note*) *(.ARM.*) }
}
