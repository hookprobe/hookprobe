// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The certificate of a cloud machine (ADR 0097 D5; `cloud` builds only): asked for and given at the serial console, kept
//! beside the root secret. The console takes a certificate for this machine's key, and the owner's word for a new data disk
//! (A1), and nothing else; it is no shell. The
//! request is made, and the pasted text is read, in the EL0 TLS server.

use super::*;
use heqk_certreq as certreq;
use heqk_certreq::paste::{Got, Paste};
use heqk_rootsecret::certificate::{PLACES, WEBSITE as WEBSITE_PLACES};

/// What `init_blob` has room for behind the key, the count and the length.
const MOST: usize = 4096 - 36;
const HOW: &str = "type here:  certificate <name> [<name> ...]   (for example: certificate example.org *.example.org)";
#[cfg(feature = "visitors")]
const HOW_WEBSITE: &str = "type here:  website certificate <name> [<name> ...]   (for example: website certificate example.org www.example.org)";

impl TlsHost {
    fn request(&mut self, names: &str, text: &mut [u8; certreq::PEM_OUT]) -> Option<usize> {
        let mut input = [0u8; 32 + 1024];
        input.get_mut(32..32 + names.len())?.copy_from_slice(names.as_bytes());
        let mut key = device_tls_scalar(side!(self))?;
        input[..32].copy_from_slice(&key);
        let r = self.call(CMD_CERT_REQUEST, 0, &input[..32 + names.len()], 0);
        for x in input[..32].iter_mut().chain(key.iter_mut()) {
            unsafe { core::ptr::write_volatile(x, 0) };
        }
        self.write(IN_OFF, &[0; 32]); // also when the server did not get that far
        self.taken(r, text)
    }

    fn accept(&mut self, text: &str, certificate: &mut [u8; certreq::CERTIFICATE_MAX]) -> Option<usize> {
        static mut INPUT: [u8; 65 + certreq::paste::ROOM] = [0; 65 + certreq::paste::ROOM];
        let input = unsafe { &mut *core::ptr::addr_of_mut!(INPUT) }; // core 0, not re-entered
        input[..65].copy_from_slice(&self.pubkey);
        input.get_mut(65..65 + text.len())?.copy_from_slice(text.as_bytes());
        let r = self.call(CMD_CERT_ACCEPT, 0, &input[..65 + text.len()], 0);
        self.taken(r, certificate)
    }

    fn taken(&self, r: Reply, out: &mut [u8]) -> Option<usize> {
        let to = out.get_mut(..r.plain_len).filter(|to| r.status == ST_OK && !to.is_empty())?;
        self.read(OUT_PLAIN_OFF, to);
        Some(r.plain_len)
    }

    /// Where its certificate is kept.
    fn places(&self) -> [u64; 2] {
        if side!(self) == 0 { PLACES } else { WEBSITE_PLACES }
    }

    /// From now on HTTPS answers with this certificate. `false`: the server refused it, and the last one is back.
    fn serve(&mut self, certificate: &[u8]) -> bool {
        if certificate.len() > MOST {
            return false;
        }
        let (was, was_len) = (self.init_blob, self.init_len);
        self.init_blob[..32].fill(0);
        self.init_blob[32..34].copy_from_slice(&1u16.to_le_bytes());
        self.init_blob[34..36].copy_from_slice(&(certificate.len() as u16).to_le_bytes());
        self.init_blob[36..36 + certificate.len()].copy_from_slice(certificate);
        self.init_len = 36 + certificate.len();
        self.init();
        if !self.ready {
            (self.init_blob, self.init_len) = (was, was_len);
            self.init();
            return false;
        }
        if side!(self) == 0 {
            unsafe { CERT_FACTS = hal::x509lite::facts(certificate) }; // what Mission Control says of itself
        }
        true
    }
}

/// The same for the side that `h` belongs to. The website has several servers, and they all answer with one certificate.
fn serve_everywhere(h: &mut TlsHost, certificate: &[u8]) -> bool {
    let took = h.serve(certificate);
    #[cfg(feature = "visitors")]
    if h.key == WEBSITE {
        unsafe { ANEW |= 1 }; // also if it is refused: its sessions are gone
        if took {
            for n in 1..HOUSES {
                if let Some(other) = place(n).and_then(|s| s.as_mut()) {
                    other.ready = other.serve(certificate); // never again with the one before
                    unsafe { ANEW |= 1 << n };
                }
            }
        }
    }
    took
}

/// The SHA-256 of the certificate as OpenSSL and browsers show it, its names and its last day.
fn tell(what: &str, certificate: &[u8]) {
    let mut sum = [0u8; 95];
    for (i, b) in boot_abi::sha256::digest(certificate).iter().enumerate() {
        const H: &[u8; 16] = b"0123456789ABCDEF";
        sum[3 * i..3 * i + 2].copy_from_slice(&[H[(b >> 4) as usize], H[(b & 15) as usize]]);
        if i < 31 {
            sum[3 * i + 2] = b':';
        }
    }
    let facts = hal::x509lite::facts(certificate).unwrap_or_default();
    kprint!(" [CERT] {}. Compare it with what the authority shows: SHA-256 {}\n", what, core::str::from_utf8(&sum).unwrap_or("?"));
    for i in 0..facts.n_names {
        kprint!(" [CERT] for {}\n", printable(facts.name(i)));
    }
    kprint!(" [CERT] until {}\n", printable(&facts.not_after.0[..facts.not_after.1 as usize]));
}

/// The certificate's own words come from outside; the console gets only plain letters.
fn printable(b: &[u8]) -> &str {
    if b.iter().all(|c| (b' '..=b'~').contains(c)) { core::str::from_utf8(b).unwrap_or("?") } else { "?" }
}

/// At the start: the certificate beside the root secret, if there is one for this key. It wins over `MCTLS.CRT`.
pub(super) fn at_start(h: &mut TlsHost) -> bool {
    let mut certificate = [0u8; certreq::CERTIFICATE_MAX];
    if let Some(c) = crate::clouddisk::certificate(PLACES, &mut certificate) {
        unsafe { PROVISIONED = true };
        if certreq::key_of(c) == Some(&h.pubkey) && h.serve(c) {
            kprint!(" [MC-TLS] HTTPS ready on :443 — the certificate beside the root secret, TLS1.3, EL0 server (ADR 0051, ADR 0097)\n");
            return true;
        }
        kprint!(" [CERT] WARNING the certificate on the disk is not for this machine's key, or it is damaged: not used\n");
    }
    if !h.ready {
        kprint!(" [CERT] this machine has no certificate yet, so no HTTPS. To get one, {}\n", HOW);
    }
    false
}

/// The website's certificate, when its server starts.
#[cfg(feature = "visitors")]
pub(super) fn website_at_start(h: &mut TlsHost) {
    let mut certificate = [0u8; certreq::CERTIFICATE_MAX];
    match crate::clouddisk::certificate(WEBSITE_PLACES, &mut certificate) {
        Some(c) if certreq::key_of(c) == Some(&h.pubkey) && h.serve(c) => kprint!(" [CERT] the website has its own key and certificate\n"),
        Some(_) => kprint!(" [CERT] WARNING the website's certificate on the disk is not for its key, or it is damaged: not used, and nobody sees the website\n"),
        None => kprint!(" [CERT] the website has no certificate yet, so nobody sees it. To get one, {}\n", HOW_WEBSITE),
    }
}

/// Another server for visitors, with what the first one has.
#[cfg(feature = "visitors")]
pub(super) fn as_the_first(h: &mut TlsHost, n: usize) {
    if let Some(first) = place(0).and_then(|s| s.as_ref()).filter(|f| f.ready) {
        (h.init_blob, h.init_len) = (first.init_blob, first.init_len);
        h.init();
    }
    kprint!(" [SITE] {} visitors at a time from now on{}\n", (n + 1) * SLOTS, if h.ready { "" } else { ": NO, this TLS server did not take the certificate" });
}

/// The one whose key a pasted certificate is for, and the certificate.
fn whose<'c>(h: &'static mut TlsHost, text: &str, certificate: &'c mut [u8; certreq::CERTIFICATE_MAX]) -> Option<(&'static mut TlsHost, &'c [u8])> {
    if let Some(n) = h.accept(text, certificate) {
        return Some((h, &certificate[..n]));
    }
    #[cfg(feature = "visitors")]
    if let Some(w) = website() {
        let n = w.accept(text, certificate)?;
        return Some((w, &certificate[..n]));
    }
    None
}

fn ask(h: &mut TlsHost, names: &str, what: &str, how: &str) {
    let mut text = [0u8; certreq::PEM_OUT];
    match h.request(names, &mut text) {
        Some(n) => kprint!("\n [CERT] the request for {}{}. Have it signed, then paste the certificate here, with its first and its last line:\n{}",
            what, names, core::str::from_utf8(&text[..n]).unwrap_or("?\n")),
        None => kprint!("\n [CERT] no request: up to {} names in small letters, the first one with at most {}. {}\n", certreq::NAMES_MAX, certreq::FIRST_MAX, how),
    }
}

/// Letters that did not come to an end are dropped after this time without a new one.
const PATIENCE_MS: i64 = 60_000;
static mut PASTE: Paste = Paste::new();

/// Once in a turn of the Mission Control loop. While letters come in it stays, at most 50 ms: a paste is fast, and the port
/// keeps only a few of them.
pub fn poll(now_ms: i64) {
    static mut LAST: (i64, i64) = (0, 0); // the last look, the last letter
    let (paste, last) = unsafe { (&mut *core::ptr::addr_of_mut!(PASTE), &mut *core::ptr::addr_of_mut!(LAST)) };
    if last.0 == now_ms {
        return; // one look in a millisecond: under a hypervisor every look costs an exit
    }
    last.0 = now_ms;
    let tick = (crate::clock::freq() / 1000).max(1);
    let from = crate::clock::ticks();
    let mut quiet = from;
    let mut any = false;
    loop {
        let t = crate::clock::ticks();
        match arch_aarch64::uart_rx::get() {
            Some(letter) => {
                (quiet, last.1, any) = (t, now_ms, true);
                if letter.lost && paste.open() {
                    paste.clear();
                    kprint!("\n [CERT] letters were lost on the way. Paste it again\n");
                }
                if (b' '..=b'~').contains(&letter.byte) && !paste.inside() {
                    kprint!("{}", letter.byte as char); // so that the owner sees what is typed
                }
                act(paste.push(letter.byte));
            }
            None if !any || t - quiet > 2 * tick => break,
            None => {}
        }
        if t - from > 50 * tick {
            break;
        }
    }
    if paste.open() && now_ms - last.1 > PATIENCE_MS {
        if paste.inside() {
            kprint!(" [CERT] the certificate did not come to its end. Paste it again\n");
        }
        paste.clear();
    }
}

fn act(got: Got) {
    if got == Got::Nothing {
        return;
    }
    if let Got::Identity(size) = got {
        crate::clouddisk::new_identity(size);
        return;
    }
    let Some(h) = host() else {
        kprint!("\n [CERT] not possible: there is no key (see [ROOT] and [MC-TLS] above)\n");
        return;
    };
    match got {
        Got::Nothing | Got::Identity(_) => {}
        Got::TooLong => kprint!("\n [CERT] too long for a certificate: dropped\n"),
        Got::Names(names) => ask(h, names, "", HOW),
        #[cfg(feature = "visitors")]
        Got::Website(names) => match website() {
            Some(w) => ask(w, names, "the website, ", HOW_WEBSITE),
            None => kprint!("\n [CERT] not possible: there is not enough memory for the website's own server\n"),
        },
        #[cfg(not(feature = "visitors"))]
        Got::Website(_) => kprint!("\n [CERT] this image shows no website\n"),
        Got::Certificate(text) => {
            let mut certificate = [0u8; certreq::CERTIFICATE_MAX];
            let Some((h, certificate)) = whose(h, text, &mut certificate) else {
                kprint!("\n [CERT] refused: this is not a whole certificate for this machine's key. Nothing was changed\n");
                return;
            };
            if !serve_everywhere(h, certificate) {
                kprint!("\n [CERT] refused by the HTTPS server ({} bytes; {} is the most). Nothing was changed\n", certificate.len(), MOST);
            } else if crate::clouddisk::keep_certificate(h.places(), certificate) {
                tell(if side!(h) == 0 { "taken and kept" } else { "taken and kept for the website" }, certificate);
            } else {
                tell("taken, but the disk does not keep it, so it is gone after a restart", certificate);
            }
        }
    }
}
