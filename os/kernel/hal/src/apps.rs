// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0095: programs that people install. This is the decision "does this package go in, and what may it do", without
//! any device access: the package (`hal::workload`), its rights (`app-rights`, the Conductor's format) and what this kernel
//! can give.
//!
//! **A program starts with exactly the rights of its signed package or not at all.** A right this kernel cannot give yet
//! refuses the package, as an unknown one does. A program that ran with less than it was made for would fail later, in
//! front of the person who installed it.
//!
//! The signatures are checked by the caller over [`App::digest`], before anything of the package is used.

use crate::workload::{self as wl, Manifest, Workload};
pub use app_rights::{Kind, Rights};

const _: () = assert!(app_rights::OFFSET == wl::RIGHTS_AT && app_rights::LEN == wl::RIGHTS_LEN);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Package(wl::Refusal),
    /// A worker-core engine is not a program people install.
    Engine,
    Rights(app_rights::Refusal),
    /// This kernel does not give this right yet.
    NotYet(Kind),
    /// More than this kernel gives one program.
    TooMuch(Kind),
}

/// A package that may go in once its signatures are checked, with everything it may do.
#[derive(Clone, Copy, Debug)]
pub struct App<'a> {
    pub package: Workload<'a>,
    pub rights: Rights,
}

impl App<'_> {
    /// What both signatures are over. The rights are inside the manifest, so they are signed too.
    pub fn digest(&self) -> [u8; 32] {
        self.package.digest()
    }
}

/// `most` is what this kernel gives one program at most, 0 for a right it cannot give. For the clock it is the shortest
/// time between two calls.
fn within(asked: &Rights, most: &Rights) -> Result<(), Refusal> {
    for k in Kind::ALL {
        let (a, m) = (asked.get(k), most.get(k));
        if a == 0 {
            continue;
        }
        if m == 0 {
            return Err(Refusal::NotYet(k));
        }
        if if k == Kind::Timer { a < m } else { a > m } {
            return Err(Refusal::TooMuch(k));
        }
    }
    Ok(())
}

/// Read a package that people install. Nothing here is trusted before the signatures over [`App::digest`] are checked.
pub fn read<'a>(package: &'a [u8], most: &Rights) -> Result<App<'a>, Refusal> {
    let (manifest, elf_len, area) = wl::parse_with_rights(package).map_err(Refusal::Package)?;
    if manifest.kind != wl::KIND_EL0 {
        return Err(Refusal::Engine);
    }
    let rights = app_rights::read(area).map_err(Refusal::Rights)?;
    within(&rights, most)?;
    let package = wl::split(package, manifest, elf_len).map_err(Refusal::Package)?;
    Ok(App { package, rights })
}

/// The signer's half: `magic ‖ manifest` with the rights in it.
pub fn header(m: &Manifest, rights: &Rights, elf_len: usize) -> Result<[u8; wl::HEADER_LEN], Refusal> {
    if m.kind != wl::KIND_EL0 {
        return Err(Refusal::Engine);
    }
    let mut h = wl::header(m, elf_len).map_err(Refusal::Package)?;
    let at = 8 + wl::RIGHTS_AT;
    h[at..at + wl::RIGHTS_LEN].copy_from_slice(&app_rights::write(rights).map_err(Refusal::Rights)?);
    Ok(h)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    /// What a kernel gives at most when it gives everything: the format's own limits.
    const ALL: Rights = Rights { io_pages: 16, front_kib: 1024, web_kib: 1024, store_kib: 16 * 1024, timer_s: 10, memory_kib: 2048, line: 1, pages: 1, service_kib: 1024 };
    /// The two largest packages there are: eight rights each, with `Web` or with `Service`. No package has both.
    const WEB: Rights = Rights { service_kib: 0, ..ALL };
    const SERVICE: Rights = Rights { web_kib: 0, ..ALL };
    /// The page server's two rights, and what the first step of the kernel gives.
    const PAGES: Rights = Rights { io_pages: 2, front_kib: 1024, ..Rights::NONE };

    fn manifest(kind: u8) -> Manifest {
        let mut name = [0; 16];
        name[..5].copy_from_slice(b"pages");
        let budget_us = if kind == wl::KIND_EL0 { 20_000 } else { 0 };
        Manifest { kind, name, version: 1, svn: 4, target: wl::TARGET_QEMU_VIRT, abi: 1, window_lo: 0x1_4000_0000, window_hi: 0x1_4040_0000, mem_max: 0x10_0000, budget_us }
    }
    fn package(h: &[u8]) -> Vec<u8> {
        let mut v = h.to_vec();
        v.extend_from_slice(b"\x7fELF");
        v.extend_from_slice(&[0xE5; wl::SIGS_LEN]);
        v
    }
    fn app(r: &Rights) -> Vec<u8> {
        package(&header(&manifest(wl::KIND_EL0), r, 4).unwrap())
    }

    #[test]
    fn the_package_comes_back_with_exactly_its_rights() {
        for r in [Rights::NONE, PAGES, WEB, SERVICE] {
            let p = app(&r);
            let a = read(&p, &ALL).unwrap();
            assert_eq!((a.rights, a.package.manifest, a.package.elf), (r, manifest(wl::KIND_EL0), &b"\x7fELF"[..]));
            assert_eq!(a.digest(), wl::signed_digest(4, &p[..wl::HEADER_LEN + 4]), "the rights are signed");
        }
        assert_ne!(read(&app(&PAGES), &ALL).unwrap().digest(), read(&app(&WEB), &ALL).unwrap().digest());
        assert_ne!(read(&app(&WEB), &ALL).unwrap().digest(), read(&app(&SERVICE), &ALL).unwrap().digest());
    }

    #[test]
    fn whoever_does_not_know_rights_refuses_them() {
        assert_eq!(wl::parse(&app(&PAGES)).unwrap_err(), wl::Refusal::Reserved);
        assert_eq!(wl::parse_header(&app(&PAGES)).unwrap_err(), wl::Refusal::Reserved);
        assert!(wl::parse(&app(&Rights::NONE)).is_ok(), "without rights it is the package of ADR 0074");
    }

    #[test]
    fn a_right_this_kernel_cannot_give_refuses_the_package() {
        for k in Kind::ALL {
            let mut most = ALL;
            *match k {
                Kind::Io => &mut most.io_pages,
                Kind::Front => &mut most.front_kib,
                Kind::Web => &mut most.web_kib,
                Kind::Store => &mut most.store_kib,
                Kind::Timer => &mut most.timer_s,
                Kind::Memory => &mut most.memory_kib,
                Kind::Line => &mut most.line,
                Kind::Pages => &mut most.pages,
                Kind::Service => &mut most.service_kib,
            } = 0;
            let asks = if k == Kind::Service { SERVICE } else { WEB };
            assert_eq!(read(&app(&asks), &most).unwrap_err(), Refusal::NotYet(k));
        }
        // a kernel that gives neither of the two new rights takes what it took before, and says which right it is
        let before = Rights { pages: 0, service_kib: 0, ..ALL };
        assert!(read(&app(&Rights { pages: 0, ..WEB }), &before).is_ok());
        assert_eq!(read(&app(&Rights { io_pages: 2, pages: 1, ..Rights::NONE }), &before).unwrap_err(), Refusal::NotYet(Kind::Pages));
        assert_eq!(read(&app(&Rights { io_pages: 2, service_kib: 1, ..Rights::NONE }), &before).unwrap_err(), Refusal::NotYet(Kind::Service));
        assert!(read(&app(&PAGES), &PAGES).is_ok());
        assert_eq!(read(&app(&PAGES), &Rights::NONE).unwrap_err(), Refusal::NotYet(Kind::Io));
    }

    #[test]
    fn more_than_this_kernel_gives_refuses_the_package() {
        let most = Rights { io_pages: 15, ..ALL };
        assert_eq!(read(&app(&WEB), &most).unwrap_err(), Refusal::TooMuch(Kind::Io));
        let most = Rights { service_kib: 700, ..ALL };
        assert_eq!(read(&app(&SERVICE), &most).unwrap_err(), Refusal::TooMuch(Kind::Service));
        assert!(read(&app(&Rights { service_kib: 700, ..SERVICE }), &most).is_ok());
        // a shorter time between two calls is more, a longer one is less
        let clock = |s| Rights { timer_s: s, ..PAGES };
        let most = clock(60);
        assert_eq!(read(&app(&clock(59)), &most).unwrap_err(), Refusal::TooMuch(Kind::Timer));
        assert!(read(&app(&clock(60)), &most).is_ok() && read(&app(&clock(61)), &most).is_ok());
    }

    #[test]
    fn the_signer_gets_no_package_that_does_not_fit() {
        let m = manifest(wl::KIND_EL0);
        assert_eq!(header(&m, &ALL, 4).unwrap_err(), Refusal::Rights(app_rights::Refusal::TooMany), "nine rights, eight places");
        let both = Rights { io_pages: 2, web_kib: 8, service_kib: 8, ..Rights::NONE };
        assert_eq!(header(&m, &both, 4).unwrap_err(), Refusal::Rights(app_rights::Refusal::Both));
    }

    #[test]
    fn an_engine_is_no_program_to_install() {
        assert_eq!(header(&manifest(wl::KIND_ENGINE), &PAGES, 4).unwrap_err(), Refusal::Engine);
        let p = package(&wl::header(&manifest(wl::KIND_ENGINE), 4).unwrap());
        assert!(wl::parse(&p).is_ok());
        assert_eq!(read(&p, &ALL).unwrap_err(), Refusal::Engine);
    }

    #[test]
    fn a_changed_byte_never_reads_as_the_same_package() {
        let p = app(&PAGES);
        let good = read(&p, &ALL).unwrap();
        for i in 0..wl::HEADER_LEN {
            for bit in 0..8 {
                let mut q = p.clone();
                q[i] ^= 1 << bit;
                if let Ok(a) = read(&q, &ALL) {
                    assert_ne!(a.digest(), good.digest(), "byte {i} bit {bit}");
                    assert!(i < 8 + wl::RIGHTS_AT || a.rights != good.rights, "byte {i} bit {bit} changed nothing a person sees");
                }
            }
        }
        // the 48 bytes after the rights stay reserved
        for i in 8 + wl::RIGHTS_AT + wl::RIGHTS_LEN..wl::HEADER_LEN {
            let mut q = p.clone();
            q[i] = 1;
            assert_eq!(read(&q, &ALL).unwrap_err(), Refusal::Package(wl::Refusal::Reserved), "byte {i}");
        }
        for n in 0..p.len() {
            assert!(read(&p[..n], &ALL).is_err(), "cut at {n}");
        }
    }
}
