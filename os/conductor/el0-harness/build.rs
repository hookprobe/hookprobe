// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // The CM5 window (feature `cm5`) or the QEMU one: hal::conductorabi::{BASE_CM5, BASE_QEMU}, as os/kernel/el0-hsh.
    let script = if std::env::var("CARGO_FEATURE_CM5").is_ok() { "link-cm5.ld" } else { "link.ld" };
    println!("cargo:rustc-link-arg=-T{dir}/{script}");
    println!("cargo:rustc-link-arg=-zmax-page-size=4096");
    println!("cargo:rustc-link-arg=--gc-sections");
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-changed=link-cm5.ld");
}
