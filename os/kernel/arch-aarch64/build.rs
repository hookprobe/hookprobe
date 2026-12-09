// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0065 step 4g S3d: `el0_keys` = the `el0-keys` AND `wpa3` features. In such a build every Wi-Fi key (PMK, SAE PT,
//! PTK, GTK, IGTK) is made and kept by el0-wpa: the in-kernel authenticator, SAE responder and group-key generation are
//! not compiled in (the kernel never holds a derived key — operator decision 2026-11-15, design D-b).
//!
//! Gap H (image size, 2026-12-09): the CYW43455 firmware is stored in the image as one LZ4 block (hal's own codec,
//! round-trip checked here) instead of raw: 609,309 -> ~488 KB, ~121 KB of the HBoot slot back. `cyw43::fwsrc`
//! unpacks it into a RAM buffer of its exact length at each bring-up. Only for a CM5 build that links the vendor
//! files (not `fwfiles`, which reads them from the boot partition).
#[path = "../hal/src/lz4.rs"]
#[allow(dead_code)]
mod lz4;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(el0_keys)");
    if std::env::var_os("CARGO_FEATURE_EL0_KEYS").is_some() && std::env::var_os("CARGO_FEATURE_WPA3").is_some() {
        println!("cargo:rustc-cfg=el0_keys");
    }
    if std::env::var_os("CARGO_FEATURE_CM5").is_some() && std::env::var_os("CARGO_FEATURE_FWFILES").is_none() {
        pack_firmware();
    }
}

/// `cyw43455-sdio.bin` -> `$OUT_DIR/cyw43455-sdio.bin.lz4` + `cyw43455-sdio.bin.len.rs` (`pub const LEN: usize`).
fn pack_firmware() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let src = std::path::Path::new(&manifest).join("../firmware/brcm/cyw43455-sdio.bin");
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed={}", std::path::Path::new(&manifest).join("../hal/src/lz4.rs").display());
    let fw = std::fs::read(&src).unwrap_or_else(|e| panic!("firmware {}: {e}", src.display()));
    let mut packed = vec![0u8; fw.len() + fw.len() / 255 + 64];
    let mut table = vec![0u32; 1 << 16];
    let n = lz4::compress(&fw, &mut packed, &mut table).expect("lz4: the firmware did not pack");
    packed.truncate(n);
    let mut back = vec![0u8; fw.len()];
    assert!(lz4::decompress(&packed, &mut back) == Some(fw.len()) && back == fw, "lz4: the firmware does not round-trip");
    let dir = std::path::Path::new(&out);
    std::fs::write(dir.join("cyw43455-sdio.bin.lz4"), &packed).expect("write firmware .lz4");
    std::fs::write(dir.join("cyw43455-sdio.bin.len.rs"), format!("pub const LEN: usize = {};\n", fw.len())).expect("write firmware .len.rs");
}
