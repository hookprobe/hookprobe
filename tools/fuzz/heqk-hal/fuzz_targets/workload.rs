#![no_main]
// ADR 0074 D1 ([P-wl-fuzz] discipline): the HQW1 workload package parser (hal::workload).
// A package needs 7,920 B of signatures before any manifest check runs, which a byte-mutating fuzzer rarely
// reaches from nothing, so half the inputs are SHAPED: the fuzzer's bytes become the manifest and the ELF, with the
// magic and a consistent ELF length forced and the signature block appended. The other half go to `parse` raw.
// A package that parses must have a self-consistent layout and a valid manifest, and the header re-encoded from
// its manifest must reproduce the package's header exactly (one definition of the layout).
use hal::workload::{header, parse, HEADER_LEN, MAGIC, SIGS_LEN};
use libfuzzer_sys::fuzz_target;

fn check(pkg: &[u8]) {
    if let Ok(w) = parse(pkg) {
        assert_eq!(w.body.len() + SIGS_LEN, pkg.len());
        assert_eq!(w.body.len(), HEADER_LEN + w.elf.len());
        let h = header(&w.manifest, w.elf.len()).expect("a parsed manifest re-encodes");
        assert_eq!(&h[..], &pkg[..HEADER_LEN]);
        let _ = w.digest();
        assert!(w.manifest.window_lo < w.manifest.window_hi);
        assert!(w.manifest.mem_max <= w.manifest.window_hi - w.manifest.window_lo);
    }
}

fuzz_target!(|data: &[u8]| {
    match data.split_first() {
        Some((&mode, rest)) if mode & 1 == 1 && rest.len() > HEADER_LEN => {
            let mut pkg = rest.to_vec();
            pkg[..8].copy_from_slice(MAGIC);
            let elf_len = (rest.len() - HEADER_LEN) as u32;
            pkg[8 + 68..8 + 72].copy_from_slice(&elf_len.to_le_bytes());
            pkg.resize(rest.len() + SIGS_LEN, 0);
            check(&pkg);
        }
        _ => check(data),
    }
});
