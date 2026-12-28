// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A mutator that knows CBOR: it changes the items of a message and writes them back well formed.
//!
//! libFuzzer changes bytes. A message of the strict profile states how many items follow, so leaving one key
//! out takes two changes at once (the key and its value, and the map's count), and each alone is refused at
//! the first check: there is nothing in between for coverage to reward. `CONFIG` without its full-tunnel key
//! was such a message. With that fault put back, 29 million byte-level runs did not find it.
use hsp_wire::{Item, Limits, Reader};

/// A small generator from libFuzzer's seed (xorshift64*).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u32) -> Rng {
        Rng(u64::from(seed).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    /// A number below `n` (0 for `n` of 0).
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        ((self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16) % n.max(1) as u64) as usize
    }
}

#[derive(Clone)]
enum Node {
    Uint(u64),
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Null,
    Array(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

/// As deep as the reader's own largest profile here, so a message cannot make this recurse further.
const LIMITS: Limits = Limits { size: 1 << 16, depth: 8, items: 1 << 12 };

fn read(r: &mut Reader<'_>) -> Option<Node> {
    Some(match r.next_item()? {
        Item::Uint(v) => Node::Uint(v),
        Item::Nint(v) => Node::Nint(v),
        Item::Bytes(b) => Node::Bytes(b.to_vec()),
        Item::Text(s) => Node::Text(s.to_string()),
        Item::Bool(b) => Node::Bool(b),
        Item::Null => Node::Null,
        Item::Array(n) => Node::Array((0..n).map(|_| read(r)).collect::<Option<_>>()?),
        Item::Map(n) => Node::Map((0..n).map(|_| Some((read(r)?, read(r)?))).collect::<Option<_>>()?),
    })
}

fn head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    match v {
        0..=23 => out.push(m | v as u8),
        24..=0xff => out.extend([m | 24, v as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((v as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((v as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(v.to_be_bytes());
        }
    }
}

fn write(n: &Node, out: &mut Vec<u8>) {
    match n {
        Node::Uint(v) => head(out, 0, *v),
        Node::Nint(v) => head(out, 1, *v),
        Node::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Node::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend(s.as_bytes());
        }
        Node::Bool(b) => out.push(0xf4 | u8::from(*b)),
        Node::Null => out.push(0xf6),
        Node::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|n| write(n, out));
        }
        Node::Map(m) => {
            head(out, 5, m.len() as u64);
            for (k, v) in m {
                write(k, out);
                write(v, out);
            }
        }
    }
}

fn count(n: &Node) -> usize {
    1 + match n {
        Node::Array(a) => a.iter().map(count).sum(),
        Node::Map(m) => m.iter().map(|(k, v)| count(k) + count(v)).sum(),
        _ => 0,
    }
}

/// The `at`-th item, counted as it is written.
fn item<'a>(n: &'a mut Node, at: &mut usize) -> Option<&'a mut Node> {
    if *at == 0 {
        return Some(n);
    }
    *at -= 1;
    match n {
        Node::Array(a) => a.iter_mut().find_map(|c| item(c, at)),
        Node::Map(m) => m.iter_mut().find_map(|(k, v)| match item(k, at) {
            Some(f) => Some(f),
            None => item(v, at),
        }),
        _ => None,
    }
}

const EDGES: [u64; 16] = [0, 1, 2, 3, 7, 23, 24, 255, 256, 1279, 1280, 0xffff, 0x1_0000, 0xffff_ffff, 1 << 32, u64::MAX];

fn number(v: u64, rng: &mut Rng) -> u64 {
    match rng.below(4) {
        0 => v.wrapping_add(1),
        1 => v.wrapping_sub(1),
        2 => v ^ (1 << rng.below(64)),
        _ => EDGES[rng.below(EDGES.len())],
    }
}

fn change(n: &mut Node, spare: &Node, rng: &mut Rng) {
    // Another item in its place; for a number mostly another number, which keeps the message's shape.
    let fits = matches!((&*n, spare), (Node::Uint(_), Node::Uint(_)) | (Node::Bytes(_), Node::Bytes(_)));
    if rng.below(if fits { 3 } else { 12 }) == 0 {
        *n = spare.clone();
        return;
    }
    match n {
        Node::Uint(v) | Node::Nint(v) => *v = number(*v, rng),
        Node::Bool(b) => *b = !*b,
        Node::Null => *n = Node::Uint(0),
        Node::Bytes(b) => match rng.below(4) {
            0 => b.push(rng.below(256) as u8),
            1 => {
                b.pop();
            }
            2 => b.clear(),
            _ if !b.is_empty() => {
                let at = rng.below(b.len());
                b[at] ^= 1 << rng.below(8);
            }
            _ => {}
        },
        Node::Text(s) => match rng.below(3) {
            0 => s.push(['a', '\n', 'é', '\u{7f}', '日'][rng.below(5)]),
            1 => {
                s.pop();
            }
            _ => s.clear(),
        },
        Node::Array(a) => {
            let at = rng.below(a.len());
            match rng.below(4) {
                0 => a.clear(),
                1 => a.push(spare.clone()),
                2 if !a.is_empty() => {
                    a.remove(at);
                }
                _ if !a.is_empty() => a.insert(at, a[at].clone()),
                _ => {}
            }
        }
        Node::Map(m) => {
            let at = rng.below(m.len());
            match rng.below(6) {
                0 => m.push((Node::Uint(rng.below(12) as u64), spare.clone())),
                1 if !m.is_empty() => m.insert(at, m[at].clone()),
                2 if m.len() > 1 => {
                    let other = rng.below(m.len());
                    let v = m[other].1.clone();
                    m[at].1 = v;
                }
                _ if !m.is_empty() => {
                    m.remove(at);
                }
                _ => {}
            }
        }
    }
}

/// Keys in the order the profile wants, so a changed message is not refused only for that.
fn sort(n: &mut Node) {
    match n {
        Node::Array(a) => a.iter_mut().for_each(sort),
        Node::Map(m) => {
            m.iter_mut().for_each(|(_, v)| sort(v));
            m.sort_by_cached_key(|(k, _)| {
                let mut b = vec![];
                write(k, &mut b);
                b
            });
        }
        _ => {}
    }
}

fn tree(msg: &[u8]) -> Option<Node> {
    read(&mut Reader::new(msg, &LIMITS).ok()?)
}

/// `msg` with one to three of its items changed, or `None` if it is not one whole message of the profile. An
/// item put in the place of another comes from `other` (`msg` itself, or another message of the input: a
/// number that means something to one command, such as an object or a namespace, is then tried in the next).
pub fn message(msg: &[u8], other: &[u8], rng: &mut Rng) -> Option<Vec<u8>> {
    let mut root = tree(msg)?;
    let mut from = tree(other)?;
    for _ in 0..1 + rng.below(3) {
        // Now and then the outermost item: where a message's own keys are.
        let mut at = if rng.below(4) == 0 { 0 } else { rng.below(count(&root)) };
        // Half the time the item at the same place: messages of one protocol begin alike, so a namespace is
        // tried for a namespace and an object for an object.
        let spares = count(&from);
        let mut there = if rng.below(2) == 0 { at.min(spares - 1) } else { rng.below(spares) };
        let spare = item(&mut from, &mut there)?.clone();
        change(item(&mut root, &mut at)?, &spare, rng);
    }
    if rng.below(8) != 0 {
        sort(&mut root);
    }
    let mut out = vec![];
    write(&root, &mut out);
    Some(out)
}

/// `out` laid over `data`, whose first `size` bytes are the input: the new size, or `None` if it does not fit.
fn put(data: &mut [u8], max: usize, out: &[u8]) -> Option<usize> {
    let room = max.min(data.len());
    (out.len() <= room).then(|| {
        data[..out.len()].copy_from_slice(out);
        out.len()
    })
}

/// For a target whose input is one message: half the time a change of its items, else libFuzzer's own.
pub fn one(data: &mut [u8], size: usize, max: usize, seed: u32) -> usize {
    let mut rng = Rng::new(seed);
    if rng.below(2) == 0 {
        if let Some(n) = message(&data[..size], &data[..size], &mut rng).and_then(|out| put(data, max, &out)) {
            return n;
        }
    }
    libfuzzer_sys::fuzzer_mutate(data, size, max)
}

/// For a target whose input is several messages ([`crate::sequence`]): change the items of one, or drop,
/// repeat or move a message; one time in four libFuzzer's own. For messages that are not CBOR (the frames of
/// `hsp-link`) only the second kind and libFuzzer's own.
pub fn several(data: &mut [u8], size: usize, max: usize, seed: u32) -> usize {
    let mut rng = Rng::new(seed);
    let mut list: Vec<Vec<u8>> = crate::sequence(&data[..size], 256).into_iter().map(<[u8]>::to_vec).collect();
    if !list.is_empty() && rng.below(4) != 0 {
        let (at, to) = (rng.below(list.len()), rng.below(list.len()));
        match rng.below(8) {
            0 => {
                list.remove(at);
            }
            1 => list.insert(to, list[at].clone()),
            2 => list.swap(at, to),
            _ => match message(&list[at], &list[to], &mut rng) {
                Some(m) => list[at] = m,
                None => return libfuzzer_sys::fuzzer_mutate(data, size, max),
            },
        }
        let mut out = vec![];
        for m in list.iter().filter(|m| m.len() <= usize::from(u16::MAX)) {
            out.extend((m.len() as u16).to_be_bytes());
            out.extend(m);
        }
        if let Some(n) = put(data, max, &out) {
            return n;
        }
    }
    libfuzzer_sys::fuzzer_mutate(data, size, max)
}
