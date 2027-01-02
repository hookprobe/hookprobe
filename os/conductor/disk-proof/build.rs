// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Links the program at 0 as a position-independent one, like os/kernel/m5probe.
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    for a in [&format!("-T{dir}/link.ld"), "--pie", "--no-dynamic-linker", "--apply-dynamic-relocs", "-znotext", "-znorelro"] {
        println!("cargo:rustc-link-arg-bins={a}");
    }
    println!("cargo:rerun-if-changed=link.ld");
}
