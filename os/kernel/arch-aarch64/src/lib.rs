// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_std]
//! aarch64 implementation of the HookProbe HAL, plus the low-level boot stub
//! and exception/IRQ vector table. This is the ONE crate allowed to know the
//! architecture; `kernel` talks to it only through `hal` traits (plus the boot
//! seam: our `_start` calls `kmain`, and `irq_entry` calls `handle_irq`).

use core::arch::global_asm;
use core::fmt::{self, Write};

mod uart; pub mod mmio;
mod exception;
pub mod crashrec;
#[cfg(feature = "cm5")]
pub mod bringup;
pub mod pan;
pub mod bpf_jit;
pub mod spec;
#[cfg(feature = "fpgrant")]
pub mod fpgrant;
#[cfg(feature = "cm5")]
pub mod gem;
#[cfg(not(feature = "gicv3"))]
pub mod gic;
// arm64-cloud tier (OCI Ampere A1 and any SBSA/QEMU-virt gic-version=3 guest): same API.
#[cfg(feature = "gicv3")]
#[path = "gic_v3.rs"]
pub mod gic;
#[cfg(feature = "cm5")]
pub mod iommu;
pub mod mmu;
#[cfg(feature = "cm5")]
pub mod mmu_cm5;
// P13 — RP1 peripheral buses (GPIO/pinmux, I2C, SPI, UART). CM5-only, additive.
#[cfg(feature = "cm5")]
pub mod rp1;
#[cfg(feature = "cm5")]
pub mod rp1_gpio;
#[cfg(feature = "cm5")]
pub mod rp1_i2c;
#[cfg(feature = "cm5")]
pub mod rp1_spi;
#[cfg(feature = "cm5")]
pub mod rp1_uartp;
#[cfg(feature = "cm5")]
pub mod rtl8111;
#[cfg(feature = "cm5")]
pub mod uplink;
// NAT engine: pure frame translation (no MMIO) — built on every target so QEMU tests it.
pub mod nat;
pub mod perfctr;
pub mod zero;
// M1.4: SHA-256 on the Armv8 SHA2 instructions (aarch64 assembly, so not on the host test build).
#[cfg(target_arch = "aarch64")]
pub mod sha256hw;
// PPPoE client engine (pure frame state machine) — built on every target so QEMU tests it.
pub mod pppoe;
// IPv6 WAN builders/parsers (RS/RA, DHCPv6 IA_PD) — pure, built on every target so QEMU tests it.
pub mod ip6;
// IPv6 LAN router + stateful firewall for the AP (RA/ND, no-NAT forwarding) — pure, QEMU-tested.
pub mod ip6lan;
// Pure AP/WAN DHCP + firmware-event + EAPOL parsers — built on every target so QEMU fuzzes them (ADR 0050 D3).
pub mod apparse;
pub mod wanparse;
pub mod dhcpd;
// The management sub-interface's ARP/ping handler — every target, so QEMU fuzzes it (ADR 0050 D3).
pub mod mgmtproto;
// G17: IPv6 on an Ethernet (DHCP / static) WAN — framing + ND/echo responder (QEMU-tested).
pub mod wan6eth;
// `block` = reject: TCP RST / ICMP(v6) administratively prohibited (task #26) — pure, QEMU-tested.
pub mod reject;
// WPA2 PMK KDF (PBKDF2-HMAC-SHA1) for P10-E STA association. CM5-only.
#[cfg(feature = "cm5")]
/// ADR 0050 D4 step 5b: the WPA crypto (SHA-1 / PRF / MIC, AES / key wrap / CMAC) lives in `hal` so `el0-lansvc`
/// runs the same code; re-exported here so the driver call sites are unchanged.
pub use hal::wpa;
// AES-128 + RFC-3394 key wrap/unwrap + CMAC (WPA2 GTK, WPA3 AKM-8 MIC). Pure — also built for QEMU ([P-sae]).
pub use hal::aes;
// The STRICT (fail-closed, never counter-seeded) rng200 leaf behind the kernel's
// production entropy source. Distinct policy from hboot::rng — see rng200.rs.
#[cfg(all(feature = "cm5", not(feature = "cleanroom-drivers")))]
pub mod rng200;
// Bench `cleanroom-drivers`: the same contract, written from permissively licensed references (see the file).
#[cfg(all(feature = "cm5", feature = "cleanroom-drivers"))]
#[path = "rng200_clean.rs"]
pub mod rng200;
#[cfg(feature = "cm5")]
pub mod soctemp;
#[cfg(feature = "cm5")]
pub mod cyw43;
// P15 — eMMC block storage: base-parameterized SDHCI + read-only eMMC driver.
#[cfg(feature = "cm5")]
pub mod sdhci;
#[cfg(feature = "cm5")]
pub mod emmc;
#[cfg(feature = "cm5")]
pub mod bt;
#[cfg(feature = "cm5")]
pub mod mailbox;
// Bench `ridtap`: what the radio scans receive, queued for el0-ridtap (backlog R0-1 / R0-3).
#[cfg(feature = "ridtap")]
pub mod ridtap;
pub mod semihosting;
pub mod syscall;
pub mod thread;
pub mod timer;
#[cfg(feature = "pci")]
pub mod pci;
#[cfg(feature = "nvme")]
pub mod nvme;
#[cfg(feature = "smccc")]
pub mod smccc;
/// ADR 0060 S0a: secondary-core start over PSCI HVC on tiers without HBoot (QEMU, OCI A1).
#[cfg(feature = "smp")]
pub mod smp;
pub mod virtio;
pub mod virtio_blk;
/// QEMU integration-test profile only (kernel `qemu-itest`): virtio-rng entropy leaf. Never in a CM5 / cloud image.
#[cfg(feature = "virtio-rng")]
pub mod virtio_rng;
/// QEMU integration-test profile only: the read-only fw_cfg interface (the per-VM KEK).
#[cfg(feature = "virtio-rng")]
pub mod fwcfg;
pub mod virtio_net;
pub mod virtio_transport;

pub use gic::Gic;
pub use mmu::Mmu;
pub use timer::GenericTimer;
pub use uart::Pl011;
/// Deferred console output for the AP loop's status block (see `uart::defer`).
pub use uart::defer as console_defer;

// _start (boot stub), __vectors / irq_entry / lower_sync_entry, and the EL0
// entry/resume glue.
#[cfg(not(feature = "cm5"))]
global_asm!(include_str!("boot.s"));
#[cfg(all(feature = "cm5", not(feature = "hboot")))]
global_asm!(include_str!("boot_cm5.s")); // firmware-direct: own console bring-up
#[cfg(feature = "hboot")]
global_asm!(include_str!("boot_hboot.s")); // launched by HBoot: minimal EL1 entry
#[cfg(not(feature = "c2b"))]
global_asm!(include_str!("vectors.s"));
// C2b (bench): the same vectors with the one scoped probe fixup assembled in (`.ifdef HEQK_C2B` in vectors.s).
#[cfg(feature = "c2b")]
global_asm!(".set HEQK_C2B, 1", include_str!("vectors.s"));
global_asm!(include_str!("syscall.s"));

/// Current Exception Level (1, 2, or 3) from `CurrentEL`.
#[inline]
pub fn current_el() -> u64 {
    let el: u64;
    unsafe { core::arch::asm!("mrs {}, CurrentEL", out(reg) el) };
    (el >> 2) & 0b11
}

/// Obtain the early debug console.
pub fn console() -> Pl011 {
    Pl011
}

/// Unmask IRQs at the CPU (PSTATE.I = 0).
#[inline]
pub fn enable_irqs() {
    unsafe { core::arch::asm!("msr daifclr, #2") };
}

/// Mask IRQs at the CPU (PSTATE.I = 1) — short critical sections (e.g. IPC).
#[inline]
pub fn disable_irqs() {
    unsafe { core::arch::asm!("msr daifset, #2") };
}

/// Formatted output to the early console (backs the kernel's `kprint!`).
pub fn _print(args: fmt::Arguments) {
    let mut u = Pl011;
    let _ = u.write_fmt(args);
}

// ===========================================================================
// CORE-1 — backend-neutral EL0 frame-mapping surface used by the capability
// system (`caps::map_frame_cap` / `caps::revoke`). Both backends map into the
// address space `page_desc`/`user_page_desc` reads back, so the map -> read ->
// revoke -> read proof is self-consistent per backend. QEMU maps into the
// GLOBAL kernel root (the p3-style demo path); CM5 into its single-AS GB5 user
// window. Migrating the live per-ASID driver grants onto this path is CORE-1's
// follow-up (they stay on the metal-proven `map_user_*_in` calls for now).
// ===========================================================================

/// Map a Frame cap's physical `pa` at EL0 `va`. `writable` => EL0 RW, else EL0
/// read-only (the rights-derived attribute a cap lacking the `W` right forces).
/// Always non-executable at EL0/EL1. Returns true on success.
pub fn map_user_frame(va: usize, pa: usize, writable: bool) -> bool {
    #[cfg(not(feature = "cm5"))]
    {
        let m = mmu::Mmu;
        if writable {
            m.map_user_data_page(va, pa)
        } else {
            m.map_user_data_ro_page(va, pa)
        }
    }
    #[cfg(feature = "cm5")]
    {
        if writable {
            mmu_cm5::map_user_data(va, pa)
        } else {
            mmu_cm5::map_user_data_ro(va, pa)
        }
    }
}

/// M5.1 (QEMU beachhead) — the CORE-1 enforced-cap mapping into a SPECIFIC per-TCB
/// address space `l1_root`, with a W^X-checked `executable` bit for the ELF loader.
/// Rights → attributes, W^X by construction:
///   * `executable`            => AP RO + EL0-executable (RO+X code)   [caller must !writable]
///   * `writable && !exec`     => AP RW + non-exec       (RW+NX data)
///   * `!writable && !exec`    => AP RO + non-exec       (RO+NX rodata)
///     The three cases are mutually exclusive; a W+X request is rejected by the caller
///     (`caps::map_frame_cap_in`) before reaching here, so no page is ever both W and X.
#[cfg(not(feature = "cm5"))]
pub fn map_user_frame_in(l1_root: usize, va: usize, pa: usize, writable: bool, executable: bool) -> bool {
    let m = mmu::Mmu;
    if executable {
        m.map_user_code_in(l1_root, va, pa) // RO + X
    } else if writable {
        m.map_user_data_in(l1_root, va, pa) // RW + NX
    } else {
        m.map_user_data_ro_in(l1_root, va, pa) // RO + NX
    }
}

/// Take the page `pa` out of the address space `l1_root` (0 = the global one) at `va`: the primitive `revoke` and
/// `delete` use to sever a Frame cap's authority. An entry that names other memory by now is left alone. True: `va`
/// does not lead to `pa` any more, on any core (the clear ends in `tlbi vaae1is; dsb ish`), read back.
pub fn unmap_user_frame_in(l1_root: usize, va: usize, pa: usize) -> bool {
    const ADDR: u64 = 0xFFFF_FFFF_F000;
    #[cfg(feature = "framefree")] // (without it no address space is ever freed)
    if l1_root != 0 && !framefree::is_root(l1_root) {
        return true; // that address space is gone, and its table's memory may hold anything now
    }
    let ours = |d: u64| d & 1 != 0 && d & ADDR == pa as u64 & ADDR;
    if ours(user_frame_desc_in(l1_root, va)) {
        #[cfg(not(feature = "cm5"))]
        mmu::Mmu.unmap_user_page_in(l1_root, va);
        #[cfg(feature = "cm5")]
        if l1_root == 0 {
            mmu_cm5::unmap_user(va);
        } else {
            mmu_cm5::unmap_user_in(l1_root, va);
        }
    }
    !ours(user_frame_desc_in(l1_root, va))
}

/// The leaf for `va` in the address space `l1_root` (0 = the global one); 0 = not mapped.
pub fn user_frame_desc_in(l1_root: usize, va: usize) -> u64 {
    #[cfg(not(feature = "cm5"))]
    {
        mmu::Mmu.page_desc_in(l1_root, va)
    }
    #[cfg(feature = "cm5")]
    {
        if l1_root == 0 { mmu_cm5::page_desc(va) } else { mmu_cm5::page_desc_in(l1_root, va) }
    }
}

/// Read back the effective descriptor at EL0 `va` (0 = not mapped). The proof
/// helper: shows a mapping present with its AP bits, then invalid after revoke.
pub fn user_frame_desc(va: usize) -> u64 {
    #[cfg(not(feature = "cm5"))]
    {
        mmu::Mmu.page_desc(va)
    }
    #[cfg(feature = "cm5")]
    {
        mmu_cm5::page_desc(va)
    }
}

/// Entry point for the kernel's `#[panic_handler]`.
pub fn on_panic(info: &core::panic::PanicInfo) -> ! {
    console_defer::end(); // a panic inside a deferred block: what the ring holds goes out first, then this
    console_defer::flush();
    let mut u = Pl011;
    let _ = writeln!(u, "\n[PANIC] {}", info);
    crashrec::write(1, 0, 0, 0, format_args!("{}", info));
    // QEMU: fail the run (a panic must never look like a clean exit).
    #[cfg(not(feature = "cm5"))]
    semihosting::exit(1);
    // Silicon (production phase 3, audit 2026-11-10): semihosting is an undefined instruction there, so a
    // panic used to leave a dead unit until the runtime watchdog fired (or forever before it is armed).
    // Same path as a fatal exception (exception.rs): mask, let the UART drain, reset through the EL2 gate.
    #[cfg(feature = "cm5")]
    {
        let _ = &semihosting::exit;
        unsafe { core::arch::asm!("msr daifset, #0xf", options(nomem, nostack)) };
        for _ in 0..50_000_000u64 {
            core::hint::spin_loop();
        }
        unsafe { core::arch::asm!("hvc #0", options(noreturn)) }
    }
}

/// The boot core's stack: painted at boot, canary + high-water mark (every target).
pub mod bootstack;

/// ADR 0061 M3/D3 (gap PS-27), BENCH feature `framefree`: the frame allocator with free shared by both MMU backends.
#[cfg(feature = "framefree")]
pub mod framefree;

/// One word of a virtual machine's own entropy, strict: `None` when the source is absent, slow or fails its test,
/// never a counter or a constant. Cloud: the hypervisor's SMCCC TRNG. QEMU integration profile: virtio-rng (the
/// kernel's `entropy.rs` refuses a build with both). A build with neither has no entropy source at all.
#[cfg(all(not(feature = "cm5"), any(feature = "smccc", feature = "virtio-rng")))]
pub fn vm_word_strict() -> Option<u64> {
    #[cfg(feature = "virtio-rng")]
    return virtio_rng::next_word_strict();
    #[cfg(not(feature = "virtio-rng"))]
    return smccc::trng_word();
}

// At the end, so that the line numbers of the shipping build stay.
#[cfg(feature = "vscsi")]
pub mod virtio_scsi;
#[cfg(feature = "uart-rx")]
pub mod uart_rx;
