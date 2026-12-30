// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The certificate of a cloud machine (ADR 0097 D5): the request is made here, where the key is used anyway, and the text
//! that the owner pastes is read here and not in the kernel.
use crate::{exit, io};
use hal::tlsabi::*;
use heqk_certreq as certreq;

pub fn run(cmd: u32, input: &mut [u8]) -> ! {
    let done = if cmd == CMD_CERT_REQUEST { request(input) } else { accept(input) };
    input.fill(0); // the key leaves the shared region
    match done {
        Some(n) => exit(ST_OK, 0, n, 0),
        None => exit(ST_CERT_REFUSED, 0, 0, 0),
    }
}

/// IN = the key (32 bytes), the names with spaces between them. OUT_PLAIN = the request as text.
fn request(input: &[u8]) -> Option<usize> {
    let scalar: &[u8; 32] = input.get(..32)?.try_into().ok()?;
    let mut names = [""; certreq::NAMES_MAX];
    let mut n = 0;
    for name in core::str::from_utf8(&input[32..]).ok()?.split_ascii_whitespace() {
        *names.get_mut(n)? = name;
        n += 1;
    }
    let public = heqk_tlsprov::public_point_from_scalar(scalar)?;
    let mut der = [0; certreq::OUT];
    let der = certreq::request(&names[..n], &public, |m| heqk_tlsprov::raw::sign(scalar, m), &mut der)?;
    let out: &mut [u8; certreq::PEM_OUT] = io(OUT_PLAIN_OFF, certreq::PEM_OUT).try_into().ok()?;
    certreq::pem(der, out).map(str::len)
}

/// IN = the public key (65 bytes), the text. OUT_PLAIN = the certificate (DER), if it was made for this key.
fn accept(input: &[u8]) -> Option<usize> {
    let public: &[u8; 65] = input.get(..65)?.try_into().ok()?;
    let out: &mut [u8; certreq::CERTIFICATE_MAX] = io(OUT_PLAIN_OFF, certreq::CERTIFICATE_MAX).try_into().ok()?;
    certreq::accept(core::str::from_utf8(&input[65..]).ok()?, public, out).map(<[u8]>::len)
}
