// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
fn main() {
    println!("cargo:rustc-link-arg=-T{}/link.ld", std::env::var("CARGO_MANIFEST_DIR").unwrap());
    println!("cargo:rerun-if-changed=link.ld");
}
