// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Passkeys in software, for the tests of this crate and of `idhost`.
#![allow(dead_code)]
use heqk_idlog::Touch;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};

pub const ORIGIN: &str = "https://hookprobe.example";

pub fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
pub fn ed(n: u8) -> ed25519_compact::KeyPair {
    ed25519_compact::KeyPair::from_seed([n; 32].into())
}

/// A passkey in software.
#[derive(Clone)]
pub struct Pk {
    pub id: Vec<u8>,
    pub k: SigningKey,
    pub flags: u8,
    pub counter: u32,
}
pub fn pk(n: u8) -> Pk {
    Pk { id: vec![n; 20], k: SigningKey::from_slice(&[n; 32]).unwrap(), flags: 5, counter: 0 }
}
pub struct Answer {
    pub id: Vec<u8>,
    pub client: Vec<u8>,
    pub auth: Vec<u8>,
    pub sig: Vec<u8>,
}
impl Answer {
    pub fn touch(&self) -> Touch<'_> {
        Touch { credential_id: &self.id, client_data: &self.client, auth_data: &self.auth, signature: &self.sig }
    }
}
pub fn client(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    const S: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bits: String = challenge.iter().map(|b| format!("{b:08b}")).collect();
    let b64: String = bits.as_bytes().chunks(6).map(|c| S[usize::from_str_radix(&format!("{:0<6}", std::str::from_utf8(c).unwrap()), 2).unwrap()] as char).collect();
    format!(r#"{{"type":"{kind}","challenge":"{b64}","origin":"{origin}"}}"#).into_bytes()
}
impl Pk {
    pub fn get_at(&self, challenge: &[u8], origin: &str) -> Answer {
        let client = client("webauthn.get", challenge, origin);
        let auth = [&sha(b"hookprobe.example")[..], &[self.flags], &self.counter.to_be_bytes()].concat();
        let s: Signature = self.k.sign_prehash(&sha(&[&auth[..], &sha(&client)].concat())).unwrap();
        Answer { id: self.id.clone(), client, auth, sig: s.to_der().as_bytes().to_vec() }
    }
    pub fn get(&self, challenge: &[u8]) -> Answer {
        self.get_at(challenge, ORIGIN)
    }
    /// (client data, attestation object) of a registration
    pub fn create(&self, challenge: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let point = self.k.verifying_key().to_sec1_point(false);
        let (x, y) = (&point.as_bytes()[1..33], &point.as_bytes()[33..65]);
        let cose = [&[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32][..], x, &[0x22, 0x58, 32], y].concat();
        let auth = [&sha(b"hookprobe.example")[..], &[self.flags | 0x40], &[0; 4], &[0; 16], &[0, self.id.len() as u8], &self.id, &cose].concat();
        let att = [&b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"[..], &[auth.len() as u8], &auth].concat();
        (client("webauthn.create", challenge, ORIGIN), att)
    }
}
