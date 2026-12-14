// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! EL0 images stored in the kernel image as LZ4 blocks (build.rs `pack_elf`, hal's own codec, round-trip checked at
//! build time) and unpacked into a kernel buffer of their exact length when asked for. Unpacked at EVERY call (a
//! load, a reset, a restore: all rare; a caller unpacks once per operation), so a reset always restores from what
//! the boot signature covers, never from a RAM copy that stayed around. A block that does not unpack (the build
//! checked it, so that would be a build fault) gives an empty slice: the ELF parser refuses it at a load, and every
//! segment copy is bounds-checked against the slice, so nothing is copied from it.

/// `packed_elf!(fn wpa_elf = "el0_wpa.elf");` defines `fn wpa_elf() -> &'static [u8]`.
#[allow(unused_macros)] // a build with no EL0 server packs nothing
macro_rules! packed_elf {
    ($(#[$m:meta])* $vis:vis fn $f:ident = $name:literal) => {
        $(#[$m])*
        $vis fn $f() -> &'static [u8] {
            mod len {
                include!(concat!(env!("OUT_DIR"), "/", $name, ".len.rs"));
            }
            static PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/", $name, ".lz4"));
            static mut BUF: [u8; len::LEN] = [0; len::LEN];
            // SAFETY: core 0 only (the EL0 loaders run there); a caller holds the slice for one operation and no
            // reference from an earlier call is used after the next call begins.
            unsafe {
                if hal::lz4::decompress(PACKED, &mut *core::ptr::addr_of_mut!(BUF)) != Some(len::LEN) {
                    return &[];
                }
                &*core::ptr::addr_of!(BUF)
            }
        }
    };
}
#[allow(unused_imports)] // a build with no EL0 server packs nothing
pub(crate) use packed_elf;
