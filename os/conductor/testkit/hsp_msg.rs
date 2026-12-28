// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HSP commands as a device writes them and answers as it reads them, for tests and fuzz targets that drive
//! `hsp_core::Core` directly. Included with `#[path]`; nothing ships from it.
#![allow(dead_code)]
use hpsf::BLOCK;
use hsp_core::{Authority, Rights, Volume};
use hsp_wire::{validate, Item, Limits, Reader, Writer};

pub struct Who {
    pub device: u64,
    /// The highest namespace it has rights in.
    pub upto: u8,
}

impl Authority for Who {
    fn device(&self) -> u64 {
        self.device
    }
    fn rights(&self, namespace: u8, _: Option<&[u8]>) -> Rights {
        let ok = namespace <= self.upto;
        Rights { read: ok, write: ok, delete: ok, status: ok }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        Volume { snapshot: true, owner: false }
    }
}

pub enum V {
    U(u64),
    B(Vec<u8>),
    Hashes(Vec<[u8; 32]>),
}

pub fn req(kind: u64, request: u64, ns: u64, fields: &[(u64, V)]) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let mut w = Writer::new(&mut buf);
    w.map(5);
    for (k, v) in [(0, 1), (1, kind), (2, request), (3, ns)] {
        w.uint(k);
        w.uint(v);
    }
    w.uint(5);
    w.map(fields.len() as u64);
    for (k, v) in fields {
        w.uint(*k);
        match v {
            V::U(x) => w.uint(*x),
            V::B(b) => w.bytes(b),
            V::Hashes(hs) => {
                w.array(hs.len() as u64);
                for h in hs {
                    w.bytes(h);
                }
            }
        }
    }
    w.finish().unwrap().to_vec()
}

pub fn chunk(blocks: usize, seed: u8) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

pub fn sha(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// An answer: its error code (0: none), and the unsigned and byte-string fields of its payload.
#[derive(Default, Debug)]
pub struct Ans {
    pub error: u64,
    pub uints: Vec<(u64, u64)>,
    pub bytes: Vec<(u64, Vec<u8>)>,
}

impl Ans {
    pub fn u(&self, k: u64) -> u64 {
        self.uints.iter().find(|f| f.0 == k).unwrap_or_else(|| panic!("no number {k} in {self:?}")).1
    }
    pub fn b(&self, k: u64) -> Vec<u8> {
        self.bytes.iter().find(|f| f.0 == k).unwrap_or_else(|| panic!("no bytes {k} in {self:?}")).1.clone()
    }
}

pub fn parse(out: &[u8]) -> Ans {
    assert_eq!(validate(out, &Limits::CONTROL), Ok(()), "an answer outside the strict profile: {out:02x?}");
    let mut r = Reader::new(out, &Limits::CONTROL).unwrap();
    let Some(Item::Map(n)) = r.next_item() else { panic!("an answer that is not a map") };
    let mut a = Ans::default();
    for _ in 0..n {
        let Some(Item::Uint(k)) = r.next_item() else { panic!("an answer with a key that is not a number") };
        let Some(Item::Map(m)) = (if k == 5 || k == 7 { r.next_item() } else { None }) else {
            r.skip().unwrap();
            continue;
        };
        for _ in 0..m {
            let Some(Item::Uint(f)) = r.next_item() else { panic!() };
            let at = r.position();
            match r.next_item() {
                Some(Item::Uint(v)) if k == 7 && f == 0 => a.error = v,
                Some(Item::Uint(v)) if k == 5 => a.uints.push((f, v)),
                Some(Item::Bytes(b)) if k == 5 => a.bytes.push((f, b.to_vec())),
                Some(Item::Array(_) | Item::Map(_)) => {
                    // Skip the whole value: read it again from its start.
                    let mut again = Reader::new(out, &Limits::CONTROL).unwrap();
                    while again.position() < at {
                        again.next_item();
                    }
                    again.skip().unwrap();
                    while r.position() < again.position() {
                        r.next_item();
                    }
                }
                _ => {}
            }
        }
    }
    a
}
