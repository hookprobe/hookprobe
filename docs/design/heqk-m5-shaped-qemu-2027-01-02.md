# heqk on a machine shaped like the NanoPi M5, in QEMU (N3)

**Research, 2027-01-02. This branch is never merged.** ADR 0064 D1 stands: the port waits for H0. Asked for by the M5 bench session; built on `main` at `f5db30560`.

**The machine:** `qemu-system-aarch64 -M virt,virtualization=on,gic-version=2 -cpu cortex-a72 -smp 8 -m 4G`, and once with `cortex-a53`, the kind of core that starts the M5.
The kernel is a flat Image at `0x4200_0000`, entered at EL2 with the device tree in x0. QEMU's own loader did that, **not U-Boot**: there is no U-Boot build on this Mac.

**Kernel features:** `netsvc,securechannel,securechannel-selftest,wpa3,smpboot,storsvc`, the QEMU flavour, not the CM5's.

## What broke, in boot order

| # | What happens | Where | Smallest change that got past it |
|---|---|---|---|
| 1 | U-Boot moves the Image to the bottom of RAM: the header does not say "stay where you are". There lies the M5's firmware | `arch-aarch64/src/boot.s`, header flags `0` | flags `0xa`. Read in the `booti` rules, **not seen**: needs U-Boot |
| 2 | The header names 4 MiB. Image, `.bss` and stack of this build take 78 MiB, so a loader may put the device tree inside | `boot.s`, `image_size` | the size from the linker script |
| 3 | Silent after the banner when loaded anywhere but at the linked address. The comment in `boot.s` says the kernel runs at any address. It does not: tables and pointers hold linked addresses | `kernel/linker.ld`, `0x4008_0000` | linked at `0x4200_0000`, U-Boot's `kernel_addr_r` on the M5. `m5probe` shows the other way: it applies its own relocations |
| 4 | Entered at EL2, `boot.s` sets only `HCR_EL2`. What EL1 reads as its own MPIDR, the timer traps and the FP traps are unknown after a real reset. QEMU resets them kindly, so nothing was seen here | `boot.s`, `drop_to_el1` | all of them set |
| 5 | Stops for good at the first core start: PSCI is called with `hvc`, and after an entry at EL2 nobody is there to answer. TF-A listens to `smc` | `arch-aarch64/src/smp.rs`, `psci_cpu_on`. The same in `smccc.rs`, not changed here. `hvc #0` as the reset in `crashrec.rs`, `exception.rs`, `lib.rs` belongs to HBoot's gate | `smc` when entered at EL2. Better: from `/psci/method` in the device tree |
| 6 | The other cores arrive at EL2, and their entry code expects EL1 | `smp.rs`, `__smp_secondary_entry` | the same step down as for core 0 |
| 7 | From the sixth worker core on: `CPU_ON refused rc=-100`, then the gate fails. The 96 page tables for worker cores are used up | `smp.rs`, `POOL` | 256 tables (1 MiB of `.bss`) |
| 8 | The device tree is looked for at the bottom of RAM, and x0 is dropped at the first instruction. So RAM and cores stay "not measured", and nobody is told that a tree was there | `boot.s`; `kernel/src/main.rs`, `p_mem_discover` | x0 kept and used; a tree of up to 1 MiB |

With 1 to 8 changed, all eight cores serve, and RAM (4,096 MiB) and cores (8) are read from the tree.

## What this machine cannot show

It has the addresses of QEMU, and they are fixed in the source:

| What | Fixed where | On the M5 (data pack) |
|---|---|---|
| Console, a PL011 | `arch-aarch64/src/uart.rs` `UART0_BASE`; `uart_rx.rs` | a DW-APB 16550 at `0x2ad4_0000`: another driver |
| GIC | `gic.rs` and, a second time, `smp.rs` (`GICD`, `GICC`) | other bases, the same registers |
| Random numbers, network, disk | virtio at `0x0a00_0000` | none of it: each needs its driver |
| PCIe | `pci.rs`, one plain configuration space | a DesignWare port with a window. `os/conductor/disk-proof/src/pci.rs` has one for the NVMe slot, **not yet tried on the board** |
| Exit and reset in tests | semihosting | PSCI over `smc` |
| RAM | `mmu.rs`: one GiB from `0x4000_0000` as normal memory, the bottom 2 MiB included; frames are handed out only from the first 512 MiB (`RAM_END`) | 4 GiB are there; the bottom 2 MiB belong to the firmware and must not be mapped |

- **Two kinds of cores.** QEMU has one kind at a time. The M5 starts on a Cortex-A53 and has four Cortex-A72 beside it, whose affinity differs in Aff1. `boot.s` looks at Aff0 only.
- **HBoot** was not part of this: it assumes RAM at 0 (data pack, section 9).

## Runs

| Changes | Machine | Result |
|---|---|---|
| 1 to 7 | M5 shape, 8 × Cortex-A72 | to the end, 322 rows pass, 0 fail |
| 1 to 7 | M5 shape, 4 × Cortex-A53 | to the end, 322 rows pass, 0 fail |
| 1 to 8 | M5 shape, 8 × Cortex-A72 | to the end, 324 rows pass, 0 fail |
| 1 to 8 | plain `virt`, 4 × Cortex-A72, entered at EL1 | to the end, 324 rows pass, 0 fail |

## The M5's own addresses (kernel feature `m5`)

`--features …,m5` takes the console at `0x2ad4_0000` (DW-APB 16550, 32-bit accesses, the settings of U-Boot kept), the GIC-400 at `0x2a70_1000` / `0x2a70_2000`, looks for no virtio device, leaves the bottom 2 MiB of RAM unmapped, and ends by PSCI `SYSTEM_RESET` over `smc`. Without the feature nothing changes.

**How it was checked without a board.** QEMU's `virt` has its PCI window there: a read gives all ones, a write goes nowhere, and both can be logged (`-trace 'memory_region_ops_*'`). The text was put together from the log.

- The text comes out whole, in 32-bit writes to the data register only, each after a read of the line status.
- Found this way: the kernel asks QEMU's host for a test argument right after the MMU is on. That instruction is an illegal one on hardware, so **the M5 would have stopped there**. Left out under `m5`.
- The firmware's reset works: with that fault the machine started again and again.
- All eight cores come up and answer. Then `[P-smp-el0]` fails. Most likely because no GIC answers at that address, so no core can be interrupted. Only the board can show the rest.

**Not shown:** the real UART and its clock, the real GIC, TF-A, U-Boot. Nothing ran on the board.
