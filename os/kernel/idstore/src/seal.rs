// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the database gets to see of a record: nothing (ADR 0092 D9).
//!
//! heqk seals every record before it hands it to the connector, with a key of that customer alone. Destroying the key
//! destroys the customer's records in every copy, backups included. The customer's and the record's number are part of
//! the seal, so a record that was moved to another place or another customer does not open.
//!
//! Sealed form: 24 bytes of nonce, the ciphertext, 16 bytes of tag (XChaCha20-Poly1305). The nonce is not random. It is
//! an HMAC of the place and the record under a second key, so different records never share one, also on a machine
//! whose randomness is bad, and the same record written again after a cut line is the same bytes, which the store
//! recognises. What still shows: numbers, sizes, times.
use boot_abi::kdf::{hkdf_expand32, hkdf_extract, hmac_sha256_2};
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{KeyInit, Tag, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const NONCE: usize = 24;
const SEAL_TAG: usize = 16;
/// What sealing adds to a record.
pub const SEAL: usize = NONCE + SEAL_TAG;

/// What a sealed text is. A name does not open as a change, nor the other way round.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// By the number of the change.
    Change,
    /// By the number of the person.
    Name,
    /// Of the record of who did what, by its number there.
    Entry,
}

/// The key of one customer.
pub struct CustomerKey {
    cipher: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<[u8; 32]>,
}

impl CustomerKey {
    /// `secret`: 32 random bytes that belong to this customer alone and are kept outside the database.
    pub fn new(secret: &[u8; 32]) -> Self {
        let prk = Zeroizing::new(hkdf_extract(b"HEQK-IDENTITY-RECORDS-v1", secret));
        CustomerKey { cipher: Zeroizing::new(hkdf_expand32(&prk, b"cipher")), nonce: Zeroizing::new(hkdf_expand32(&prk, b"nonce")) }
    }

    /// Seal what this customer has under this number into `out`. `None`: `out` is too small.
    pub fn seal(&self, kind: Kind, tenant: &[u8; 16], number: u64, record: &[u8], out: &mut [u8]) -> Option<usize> {
        let place = place(kind, tenant, number);
        let mac = hmac_sha256_2(&*self.nonce, &place, record); // the place has one length, so nothing can be shifted
        let len = record.len().checked_add(SEAL)?;
        let (nonce, rest) = out.get_mut(..len)?.split_at_mut_checked(NONCE)?;
        let (text, tag) = rest.split_at_mut_checked(record.len())?;
        nonce.copy_from_slice(mac.get(..NONCE)?);
        text.copy_from_slice(record);
        let t = self.aead().encrypt_in_place_detached(XNonce::from_slice(nonce), &place, text).ok()?;
        tag.copy_from_slice(&t);
        Some(len)
    }

    /// Open what the store returned for this number of this customer. `None`: it is not that.
    pub fn open(&self, kind: Kind, tenant: &[u8; 16], number: u64, sealed: &[u8], out: &mut [u8]) -> Option<usize> {
        let (nonce, rest) = sealed.split_at_checked(NONCE)?;
        let len = rest.len().checked_sub(SEAL_TAG)?;
        let (text, tag) = rest.split_at_checked(len)?;
        let out = out.get_mut(..len)?;
        out.copy_from_slice(text);
        if self.aead().decrypt_in_place_detached(XNonce::from_slice(nonce), &place(kind, tenant, number), out, Tag::from_slice(tag)).is_err() {
            out.fill(0);
            return None;
        }
        Some(len)
    }

    fn aead(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.cipher).into())
    }
}

fn place(kind: Kind, tenant: &[u8; 16], number: u64) -> [u8; 25] {
    let mut b = [0; 25];
    let kind = match kind {
        Kind::Change => 1,
        Kind::Name => 2,
        Kind::Entry => 3,
    };
    for (to, from) in b.iter_mut().zip([kind].into_iter().chain(*tenant).chain(number.to_be_bytes())) {
        *to = from;
    }
    b
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::panic)]
mod tests {
    use super::*;
    use std::vec::Vec;
    const T: [u8; 16] = *b"customer-number1";

    fn seal(k: &CustomerKey, t: &[u8; 16], n: u64, r: &[u8]) -> Vec<u8> {
        let mut b = [0; 6000];
        let len = k.seal(Kind::Change, t, n, r, &mut b).unwrap();
        assert_eq!(len, r.len() + SEAL);
        b[..len].to_vec()
    }
    fn open(k: &CustomerKey, t: &[u8; 16], n: u64, s: &[u8]) -> Option<Vec<u8>> {
        let mut b = [7; 6000];
        let len = k.open(Kind::Change, t, n, s, &mut b);
        if len.is_none() {
            assert!(!b.windows(6).any(|w| w == b"record"), "clear text of a refused record");
        }
        len.map(|n| b[..n].to_vec())
    }

    #[test]
    fn only_in_its_place_and_with_its_key() {
        let (k, other) = (CustomerKey::new(&[1; 32]), CustomerKey::new(&[2; 32]));
        let r = b"a record with a name in it".as_slice();
        let s = seal(&k, &T, 5, r);
        assert_eq!(open(&k, &T, 5, &s).as_deref(), Some(r));
        assert!(!s.windows(4).any(|w| r.windows(4).any(|x| x == w)));
        for got in [open(&other, &T, 5, &s), open(&k, &T, 6, &s), open(&k, &[9; 16], 5, &s)] {
            assert_eq!(got, None);
        }
        for kind in [Kind::Name, Kind::Entry] {
            assert_eq!(k.open(kind, &T, 5, &s, &mut [0; 99]), None);
        }
        for i in 0..s.len() * 8 {
            let mut bad = s.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert_eq!(open(&k, &T, 5, &bad), None, "bit {i}");
        }
        for n in 0..s.len() {
            assert_eq!(open(&k, &T, 5, &s[..n]), None);
        }
        assert_eq!(open(&k, &T, 5, &[&s[..], &[0]].concat()), None);
        assert_eq!(k.seal(Kind::Change, &T, 5, r, &mut [0; 20]), None);
        assert_eq!(k.open(Kind::Change, &T, 5, &s, &mut [0; 20]), None);
    }

    /// The same record again gives the same bytes. Anything else gives another nonce.
    #[test]
    fn one_nonce_per_record() {
        let k = CustomerKey::new(&[1; 32]);
        let first = seal(&k, &T, 5, b"record");
        assert_eq!(first, seal(&k, &T, 5, b"record"));
        let mut seen = Vec::from([first[..24].to_vec()]);
        for (t, n, r) in [(T, 5, b"recorf"), (T, 6, b"record"), ([9; 16], 5, b"record")] {
            let nonce = seal(&k, &t, n, r)[..24].to_vec();
            assert!(!seen.contains(&nonce));
            seen.push(nonce);
        }
        assert_eq!(open(&k, &T, 1, &seal(&k, &T, 1, b"")).as_deref(), Some(&[][..]));
    }

    /// Written down once, so that no later version makes the stored records unreadable without anybody noticing. The
    /// value comes from a separate implementation in Python.
    #[test]
    fn the_stored_form_does_not_change() {
        let k = CustomerKey::new(&[1; 32]);
        let s: std::string::String = seal(&k, &T, 5, b"record").iter().map(|b| std::format!("{b:02x}")).collect();
        assert_eq!(s, "8a61b8c66a4b397406d141918c42349dab7061ffaf704411cbdccaebd079b67e5d09dae611a58015cf4b519ed454");
    }
}
