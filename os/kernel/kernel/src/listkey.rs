// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH ONLY (`listkey`): a renewed Shield list, signed with a key that can sign lists and nothing else
//! (docs/research/neuro/135, operator 2026-12-29).
//!
//! The weekly list is signed by a job, not by a person, so its key must be worth little to a thief. The renewed list
//! is therefore a list of its OWN beside the operator's `BLOCK.TXT` / `ALLOW.TXT`, not a second key for them:
//!
//! - **Its own key and tags.** `HEQK_LIST_PUBKEY` at build time; no key = no renewed list, never "unsigned accepted".
//!   The tags are its own, so its signature fits no other file even if the keys were mixed up, and the operator's
//!   signature does not fit here. A list key equal to the operator's or the owner's key is refused.
//! - **Asked last.** The renewed list answers only for a name about which the operator's list says nothing. It can
//!   neither unblock what the operator blocks nor block what the operator allows.
//! - **Names only.** A list may carry `#! category=`. The other `#!` lines are settings (the level, encrypted DNS,
//!   Private Relay): in the operator's list they work, here they are counted and ignored.
//! - **Adverts, trackers and general.** A name in any other category is counted and ignored. An owner cannot release a
//!   name marked as malware or phishing (ADR 0057 D4), and a key that signs by itself every week must not have that
//!   power (ADR 0093, Conductor 2026-12-29).
//! - **Its own number.** The day and a counter: 2026122901 is the first list of 29 December 2026 (draft ADR 0093 of
//!   PR #3225). The operator's generation is not touched, so a thief cannot sign a huge number and lock the operator's
//!   later lists out.
//! - **A pair.** Both files, with the same generation, or neither.
//!
//! What a stolen list key can still do: block names until the owner releases them (not the floor, not what the
//! operator's list allows) and stop blocking names only the renewed list had.
//!
//! Not here yet: how the files reach the device, the floor under the generation, replacing the key on a running
//! device. Files on the boot partition: `RBLOCK.TXT/.SIG`, `RALLOW.TXT/.SIG`.

use super::{block_cat, cat_from, CAT_ADS, CAT_TRACKERS, check_sig, fnv, parse_line, sort_dedup, trim, LoadErr, Verdict, ALLOW_CAP, BLOCK_CAP, CAT_GENERAL, CAT_NONE, MAX_FILE};
use hal::BlockDev;

include!(concat!(env!("OUT_DIR"), "/list_key.rs")); // LIST_PUBKEY: Option<[u8; 32]>

const BLOCK_MAGIC: &[u8; 8] = b"HQLBSG1\0";
const BLOCK_TAG: &[u8; 6] = b"HQLBK1";
const ALLOW_MAGIC: &[u8; 8] = b"HQLASG1\0";
const ALLOW_TAG: &[u8; 6] = b"HQLAW1";

static mut BLOCK: [u64; BLOCK_CAP] = [0; BLOCK_CAP];
static mut ALLOW: [u64; ALLOW_CAP] = [0; ALLOW_CAP];
static mut LENS: (usize, usize) = (0, 0);

/// Why no renewed list is in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// This image holds no list key.
    NoKey,
    /// A key of small order: signatures under it can be made without a private key.
    WeakKey,
    /// The list key is the operator's or the owner's key: it could sign more than lists.
    KeyNotSeparate,
    /// No renewed list on the device.
    NoFiles,
    /// One of the two files is missing.
    HalfMissing,
    /// The number is not a day and a counter.
    BadNumber,
    /// The two files have different numbers.
    PairDiffers,
    Block(LoadErr),
    Allow(LoadErr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// The number of the list in use.
    pub list: Result<u64, Why>,
    pub settings_ignored: u32,
    /// Names in a category this list may not use.
    pub category_ignored: u32,
    pub skipped: u32,
    pub truncated: u32,
}
const fn none(why: Why) -> Info {
    Info { list: Err(why), settings_ignored: 0, category_ignored: 0, skipped: 0, truncated: 0 }
}
static mut INFO: Info = none(Why::NoFiles);

fn tables() -> (&'static [u64], &'static [u64]) {
    // SAFETY: written at load time only, on the core that also answers DNS; no lookup runs during a load.
    unsafe { (&(&*core::ptr::addr_of!(BLOCK))[..LENS.0], &(&*core::ptr::addr_of!(ALLOW))[..LENS.1]) }
}

/// Nothing renewed is blocked (the alias walk of an answer may then be skipped).
pub fn is_empty() -> bool {
    tables().0.is_empty()
}

fn clear() {
    unsafe { LENS = (0, 0) };
}

/// YYYYMMDDNN: a day that exists, and a counter from 1. Anything else is refused, so the number cannot run away.
fn is_number(g: u64) -> bool {
    let (y, m, d, n) = (g / 1_000_000, g / 10_000 % 100, g / 100 % 100, g % 100);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        4 | 6 | 9 | 11 => 30,
        2 => 28 + leap as u64,
        1..=12 => 31,
        _ => return false,
    };
    (2026..=2099).contains(&y) && (1..=days).contains(&d) && n > 0
}

/// The lines of one verified file into the tables.
struct Names {
    line: [u8; 300],
    ll: usize,
    overlong: bool,
    allow_file: bool,
    /// The category of the names that follow; `None` = one this list may not use.
    cat: Option<u8>,
    info: Info,
}

impl Names {
    fn end_line(&mut self) {
        let (n, overlong) = (core::mem::take(&mut self.ll), core::mem::take(&mut self.overlong));
        if overlong {
            self.info.skipped += 1;
            return;
        }
        let l = trim(&self.line[..n]);
        if let Some(rest) = l.strip_prefix(b"#!") {
            let eq = rest.iter().position(|&c| c == b'=').unwrap_or(rest.len());
            match trim(&rest[..eq]) {
                b"category" if !self.allow_file => self.cat = cat_from(trim(rest.get(eq + 1..).unwrap_or(b""))).filter(|c| [CAT_ADS, CAT_TRACKERS, CAT_GENERAL].contains(c)),
                _ => self.info.settings_ignored += 1,
            }
            return;
        }
        match parse_line(l) {
            Ok(Some((d, allow))) => {
                let h = fnv(d);
                let to_allow = allow || self.allow_file;
                let Some(cat) = self.cat.or(to_allow.then_some(CAT_NONE)) else {
                    self.info.category_ignored += 1;
                    return;
                };
                // SAFETY: as `tables`; each index is checked against the capacity.
                let fits = unsafe {
                    if to_allow {
                        let ok = LENS.1 < ALLOW_CAP;
                        if ok {
                            (*core::ptr::addr_of_mut!(ALLOW))[LENS.1] = h;
                            LENS.1 += 1;
                        }
                        ok
                    } else {
                        let ok = LENS.0 < BLOCK_CAP;
                        if ok {
                            (*core::ptr::addr_of_mut!(BLOCK))[LENS.0] = (h & !7) | cat as u64;
                            LENS.0 += 1;
                        }
                        ok
                    }
                };
                self.info.truncated += !fits as u32;
            }
            Ok(None) => {}
            Err(()) => self.info.skipped += 1,
        }
    }

    fn feed(&mut self, chunk: &[u8]) {
        for &c in chunk {
            match c {
                b'\n' | b'\r' => self.end_line(),
                0 => {}
                _ if self.ll < self.line.len() => {
                    self.line[self.ll] = c;
                    self.ll += 1;
                }
                _ => self.overlong = true,
            }
        }
    }
}

/// One file with its signature sector. `read(len, f)` gives its first `len` bytes in pieces.
struct File<'a> {
    sig: Option<[u8; 512]>,
    cap: u64,
    read: &'a dyn Fn(u64, &mut dyn FnMut(&[u8])) -> Option<()>,
}

impl File<'_> {
    fn digest(&self, len: u64, also: &mut dyn FnMut(&[u8])) -> Option<[u8; 32]> {
        if len > self.cap {
            return None;
        }
        let mut h = boot_abi::sha256::Hasher::new();
        (self.read)(len, &mut |c| {
            h.update(c);
            also(c)
        })?;
        Some(h.finish())
    }

    /// (generation, length, digest) of a file whose signature holds. Nothing of it has been read as a list yet.
    fn verified(&self, magic: &[u8; 8], tag: &[u8; 6], key: &[u8; 32]) -> Result<(u64, u64, [u8; 32]), LoadErr> {
        let sig = self.sig.as_ref().ok_or(LoadErr::SigMissing)?;
        let mut d = [0u8; 32];
        let (gen, len) = check_sig(magic, tag, sig, key, &mut |len| {
            d = self.digest(len, &mut |_| {})?;
            Some(d)
        })?;
        Ok((gen, len, d))
    }
}

/// Both files verified, with one number, then read. `others`: the keys a list key must not be.
fn load_pair(key: Option<&[u8; 32]>, others: &[Option<[u8; 32]>], block: Option<File>, allow: Option<File>) -> Info {
    clear();
    let info = read_pair(key, others, block, allow).unwrap_or_else(none);
    if info.list.is_err() {
        clear();
    }
    // SAFETY: as `tables`.
    unsafe {
        LENS = (sort_dedup(&mut (&mut *core::ptr::addr_of_mut!(BLOCK))[..LENS.0]), sort_dedup(&mut (&mut *core::ptr::addr_of_mut!(ALLOW))[..LENS.1]));
        INFO = info;
    }
    info
}

fn read_pair(key: Option<&[u8; 32]>, others: &[Option<[u8; 32]>], block: Option<File>, allow: Option<File>) -> Result<Info, Why> {
    let key = key.ok_or(Why::NoKey)?;
    if hal::smallorder::is_small_order(key) {
        return Err(Why::WeakKey);
    }
    if others.contains(&Some(*key)) {
        return Err(Why::KeyNotSeparate);
    }
    let (block, allow) = match (block, allow) {
        (Some(b), Some(a)) => (b, a),
        (None, None) => return Err(Why::NoFiles),
        _ => return Err(Why::HalfMissing),
    };
    let b = block.verified(BLOCK_MAGIC, BLOCK_TAG, key).map_err(Why::Block)?;
    let a = allow.verified(ALLOW_MAGIC, ALLOW_TAG, key).map_err(Why::Allow)?;
    if !is_number(b.0) {
        return Err(Why::BadNumber);
    }
    if a.0 != b.0 {
        return Err(Why::PairDiffers);
    }
    let mut n = Names { line: [0; 300], ll: 0, overlong: false, allow_file: false, cat: Some(CAT_GENERAL), info: Info { list: Ok(b.0), settings_ignored: 0, category_ignored: 0, skipped: 0, truncated: 0 } };
    // the bytes read as a list are the bytes that were verified
    let same = block.digest(b.1, &mut |c| n.feed(c)) == Some(b.2);
    n.end_line();
    if !same {
        return Err(Why::Block(LoadErr::DigestMismatch));
    }
    n.allow_file = true;
    let same = allow.digest(a.1, &mut |c| n.feed(c)) == Some(a.2);
    n.end_line();
    if !same {
        return Err(Why::Allow(LoadErr::DigestMismatch));
    }
    Ok(n.info)
}

/// With the operator's lists, at boot and after an upload (`shield::load`).
pub fn load<D: BlockDev>(dev: &D, p1: u64) {
    let find = |name: &[u8; 11]| if p1 != 0 { crate::fat::locate_contiguous(dev, p1, name) } else { None };
    let sig = |name: &[u8; 11]| {
        let mut s = [0u8; 512];
        find(name).and_then(|(l, _)| dev.read_block(l, &mut s).ok()).map(|_| s)
    };
    let (b, a) = (find(b"RBLOCK  TXT"), find(b"RALLOW  TXT"));
    let read_b = |len: u64, f: &mut dyn FnMut(&[u8])| crate::store::stream_blocks(dev, b?.0, len, f);
    let read_a = |len: u64, f: &mut dyn FnMut(&[u8])| crate::store::stream_blocks(dev, a?.0, len, f);
    let block = b.map(|(_, n)| File { sig: sig(b"RBLOCK  SIG"), cap: (n * 512).min(MAX_FILE), read: &read_b });
    let allow = a.map(|(_, n)| File { sig: sig(b"RALLOW  SIG"), cap: (n * 512).min(MAX_FILE), read: &read_a });
    let i = load_pair(LIST_PUBKEY.as_ref(), &[crate::policysig::key(), crate::policysig::config_key()], block, allow);
    arch_aarch64::_print(format_args!(" [SHIELD-RENEWED] {:?}: {} names blocked, {} allowed, {} settings lines and {} names of other categories ignored, {} lines skipped, {} did not fit\n",
        i.list, tables().0.len(), tables().1.len(), i.settings_ignored, i.category_ignored, i.skipped, i.truncated));
}

/// The renewed list's answer for a normalised name about which the operator's list says nothing: the longest match,
/// an allow before a block, as there.
pub fn classify(name: &[u8]) -> (Verdict, u8) {
    let (bt, at) = tables();
    for h in suffixes(name) {
        if at.binary_search(&h).is_ok() {
            return (Verdict::AllowRule, CAT_NONE);
        }
        if let Some(c) = block_cat(bt, h) {
            return (Verdict::Blocked, c);
        }
    }
    (Verdict::Allowed, CAT_NONE)
}

/// The category of the longest blocked match (`shield::category_of`, which ignores allows).
pub fn category_of(name: &[u8]) -> u8 {
    suffixes(name).find_map(|h| block_cat(tables().0, h)).unwrap_or(CAT_NONE)
}

/// The hashes of `name` and its parents, longest first; a bare top-level name is none of them.
fn suffixes(name: &[u8]) -> impl Iterator<Item = u64> + '_ {
    let mut rest = Some(name).filter(|n| n.contains(&b'.'));
    core::iter::from_fn(move || {
        let n = rest?;
        rest = n.iter().position(|&c| c == b'.').map(|p| &n[p + 1..]).filter(|r| r.contains(&b'.'));
        Some(fnv(n))
    })
}

/// `,"renewed":{..}` at the end of `GET /api/dns`'s `lists`.
#[cfg(feature = "netsvc")]
pub fn render(out: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let i = unsafe { INFO };
    let _ = write!(out, ",\"renewed\":{{\"number\":{},\"blocked_domains\":{},\"allowed_domains\":{},\"settings_ignored\":{},\"category_ignored\":{},\"skipped_lines\":{},\"truncated\":{},\"not_used\":",
        i.list.unwrap_or(0), tables().0.len(), tables().1.len(), i.settings_ignored, i.category_ignored, i.skipped, i.truncated);
    match i.list {
        Ok(_) => out.raw("null"),
        Err(w) => {
            let _ = write!(out, "\"{:?}\"", w);
        }
    }
    out.raw("}");
}

#[cfg(not(feature = "cm5"))]
#[path = "listkeytest.rs"]
mod test;
#[cfg(not(feature = "cm5"))]
pub use test::selftest;
