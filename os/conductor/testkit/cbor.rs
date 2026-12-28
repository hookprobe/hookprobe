// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the strict CBOR reader gives for a message, written back: shared by the mutation test of `hsp-wire`
//! and the fuzz target `hsp_cbor`. Included with `#[path]`; nothing ships from it.
#![allow(dead_code)]
use hsp_wire::{Item, Limits, Reader, Writer};

/// The items of `msg` and how deep it nests, counted here from what the reader gives.
pub fn shape(msg: &[u8], limits: &Limits) -> Option<(usize, usize, Vec<u8>)> {
    let mut r = Reader::new(msg, limits).ok()?;
    let mut buf = vec![0u8; msg.len() + 16];
    let mut w = Writer::new(&mut buf);
    // Open containers: how many items each still waits for.
    let (mut open, mut items, mut deepest): (Vec<u64>, usize, usize) = (vec![], 0, 0);
    while let Some(i) = r.next_item() {
        items += 1;
        while open.last() == Some(&0) {
            open.pop();
        }
        if let Some(n) = open.last_mut() {
            *n -= 1;
        }
        match i {
            Item::Uint(v) => w.uint(v),
            Item::Nint(v) => w.nint(v),
            Item::Bytes(b) => w.bytes(b),
            Item::Text(s) => w.text(s),
            Item::Bool(b) => w.bool(b),
            Item::Null => w.null(),
            Item::Array(n) => {
                w.array(n);
                open.push(n);
                deepest = deepest.max(open.len());
            }
            Item::Map(n) => {
                w.map(n);
                open.push(n.checked_mul(2).expect("a map of more pairs than a message can hold was read"));
                deepest = deepest.max(open.len());
            }
        }
        assert!(items <= msg.len(), "more items than bytes");
    }
    assert_eq!(r.position(), msg.len(), "the reader stopped before the end of a message it accepted");
    Some((items, deepest, w.finish().expect("what was read can be written").to_vec()))
}

/// A message as a tree, to change one field of an answer and write it back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    U(u64),
    N(u64),
    B(Vec<u8>),
    T(String),
    Bool(bool),
    Null,
    A(Vec<Val>),
    M(Vec<(Val, Val)>),
}

impl Val {
    pub fn read(msg: &[u8]) -> Option<Val> {
        fn one(r: &mut Reader<'_>) -> Option<Val> {
            Some(match r.next_item()? {
                Item::Uint(v) => Val::U(v),
                Item::Nint(v) => Val::N(v),
                Item::Bytes(b) => Val::B(b.to_vec()),
                Item::Text(s) => Val::T(s.to_string()),
                Item::Bool(b) => Val::Bool(b),
                Item::Null => Val::Null,
                Item::Array(n) => Val::A((0..n).map(|_| one(r)).collect::<Option<_>>()?),
                Item::Map(n) => Val::M((0..n).map(|_| Some((one(r)?, one(r)?))).collect::<Option<_>>()?),
            })
        }
        one(&mut Reader::new(msg, &Limits::CONTROL).ok()?)
    }

    pub fn bytes(&self) -> Vec<u8> {
        fn one(v: &Val, w: &mut Writer<'_>) {
            match v {
                Val::U(v) => w.uint(*v),
                Val::N(v) => w.nint(*v),
                Val::B(b) => w.bytes(b),
                Val::T(s) => w.text(s),
                Val::Bool(b) => w.bool(*b),
                Val::Null => w.null(),
                Val::A(a) => {
                    w.array(a.len() as u64);
                    a.iter().for_each(|v| one(v, w));
                }
                Val::M(m) => {
                    w.map(m.len() as u64);
                    for (k, v) in m {
                        one(k, w);
                        one(v, w);
                    }
                }
            }
        }
        let mut buf = vec![0u8; 65_536];
        let mut w = Writer::new(&mut buf);
        one(self, &mut w);
        w.finish().expect("a tree that fits").to_vec()
    }

    /// Field `key` of a map with numbered fields.
    pub fn at(&mut self, key: u64) -> Option<&mut Val> {
        let Val::M(m) = self else { return None };
        m.iter_mut().find(|(k, _)| *k == Val::U(key)).map(|(_, v)| v)
    }

    pub fn uint(&self) -> Option<u64> {
        if let Val::U(v) = self { Some(*v) } else { None }
    }
}
