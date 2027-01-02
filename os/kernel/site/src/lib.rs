// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A public website on heqk, with fixed pages and nothing else: no login, no cookie, no database, no file system.
//!
//! All pages are one package, made on a build host and signed there. Its **front** says which pages there are; behind it
//! come the pages. [`Site::open`] checks all of the front once, [`Site::holds`] the pages. [`answer`] reads one request and
//! says what to send: a head, which it writes, and which bytes of the package follow. It sees the front only and never a
//! page. So it can run in a small isolated server, and the kernel sends the page from where it lies, in pieces.
//!
//! **What a visitor can do:** ask for a page (`GET`) or only for its head (`HEAD`). A request that brings a body, folds a
//! header, names two hosts or is unclear in any other way ends the connection: two servers behind each other must never
//! read one request differently. The one exception is a form, see [`form`].
//!
//! **For the caller:** once, after loading: [`Site::open`], the signature over [`Site::message`], and the pages with [`Site::pages`], in
//! pieces as they come from the store. `open` and `pages` read everything, so keep the [`Site`] and never do it for each request.
//! Refuse a `generation` lower than the last one. If [`answer`] runs in an isolated server, read what it says with
//! [`exchange::take_from`], and send the page with [`sending::Sending`]. Limit connections and time; nothing here knows about either. After an answer with `keep` = false, close.
//!
//! **New pages without a new signature:** a program on the device may make a second, small package in the same format. The signed one
//! says in a list what the second may bring, as a type and a path: `text/html /blog/*`. [`Served::add`] refuses the whole second package
//! if anything in it is not in the list, leads to another address, or is to be kept by visitors for a year. Header lines always come from the
//! signed package, as do the names of the website, and its redirects stay. Nobody has signed the second one, so the caller proves in another way that it is its own.
//!
//! **Two websites in one package,** signed and changed together, for example a website and its documentation. The other one has names and header
//! lines of its own. Its pages lie below [`OTHER`] in the package, and that is no address: a visitor gets them only under the other one's names, without
//! [`OTHER`] in front, and never a page of the website that was not asked for. Which one it is, the `Host` of each request says. A form, and what a
//! second package brings, belong to the first website.
//!
//! `no_std`, no allocation, no panic.
//!
//! # The package
//!
//! | Bytes | What |
//! |---|---|
//! | 0..64 | magic `HQSITE1\0`, generation u64, length of the whole u64, entries u32, text u32, headers u32, list u32, names u32, the other website's names u32, its headers u32, 12 zero bytes |
//! | 64 for each entry | path (offset u32, length u16), [`Kind`] u8, gzip u8, type u8, lasting u8, 2 zero bytes, page (offset u32, length u32), 12 zero bytes, sha256 of the page |
//! | text | first the header lines that every answer gets, then the list of what a second package may bring, then the names of the website, then names and header lines of the other one, then paths and the addresses that redirects lead to |
//! | the rest | the pages, one after the other |
//!
//! Little-endian. Entries are in the order of their paths, each path once. A page's offset counts from the first page; that of
//! a redirect is its address in the text, and its sum is zero. The signature covers the front, and the front holds the sum of each page.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

pub mod early;
pub mod exchange;
pub mod form;
mod http;
pub mod sending;
pub mod signed;
pub use http::{answer, answer_from, first_name, head, host, say, visitor, Answer, Said, HEAD_MAX, MISDIRECTED, OUT};

use sha2::{Digest, Sha256};

pub const MAGIC: &[u8; 8] = b"HQSITE1\0";
/// The first bytes of what is signed: see [`Site::message`].
pub const TAG: &[u8; 10] = b"HQ-site-v1";
/// `TAG || generation || length of the package || sha256(front)`, the numbers as u64.
pub const MESSAGE: usize = 58;
pub const HEADER: usize = 64;
pub const ENTRY: usize = 64;
/// The longest path, and the longest address that a redirect leads to.
pub const PATH_MAX: usize = 512;
/// The most bytes of header lines that every answer gets.
pub const LINES_MAX: usize = 2048;
/// The most bytes of the list of what a second package may bring.
pub const LIST_MAX: usize = 2048;
/// And its most lines: each page of a second package is held against each of them, in one call with a fixed time.
pub const LIST_LINES: usize = 16;
/// The longest second package, and its longest front.
pub const ADDED_MAX: usize = 2 << 20;
pub const ADDED_FRONT_MAX: usize = 256 << 10;
/// The most names of one website, and the longest: what the first packet of a connection is looked at with holds no longer one.
pub const NAMES: usize = 8;
pub const NAME_MAX: usize = 63;
/// The page for everything that is not there.
pub const MISSING: &str = "/404.html";
/// Before the paths of the other website in a package that holds two.
pub const OTHER: &str = "/~other";

/// The content types, by their number in an entry.
pub const TYPES: [&str; 18] = [
    "application/octet-stream", "text/html; charset=utf-8", "text/css; charset=utf-8", "text/javascript; charset=utf-8",
    "application/json", "application/xml; charset=utf-8", "text/plain; charset=utf-8", "text/markdown; charset=utf-8",
    "image/svg+xml", "image/png", "image/jpeg", "image/webp", "image/avif", "image/gif", "image/x-icon", "font/woff2",
    "application/manifest+json", "application/pdf",
];

/// Lines that only the server itself writes.
const OURS: [&str; 14] = [
    "content-length", "content-type", "content-encoding", "transfer-encoding", "connection", "keep-alive", "location", "etag",
    "cache-control", "vary", "date", "set-cookie", "allow", "upgrade",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Page,
    /// 301
    Moved,
    /// 302
    Found,
}

/// Why a package is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not this format, or a length that does not fit.
    Shape,
    /// A byte that must be zero is not, or a number nobody knows.
    Unknown,
    /// A path that is not one, twice there, or not in order.
    Path,
    /// A header line that is not allowed in here.
    Line,
    /// A redirect to something that is no address.
    Address,
    /// The list of what a second package may bring is not one.
    List,
    /// What should be names of a website are none.
    Name,
    /// A second package that brings what the signed one does not allow, or that is too large.
    Closed,
}

#[derive(Clone, Copy, Debug)]
pub struct Page<'a> {
    pub path: &'a str,
    pub kind: Kind,
    pub gzip: bool,
    /// Its address changes with its content, so it may be kept for a year.
    pub lasting: bool,
    pub content_type: &'static str,
    /// Where it lies in the package.
    pub at: usize,
    pub len: usize,
    pub sum: [u8; 32],
    /// Where a redirect leads. Empty for a page.
    pub to: &'a str,
    /// It lies in the second package, not in the signed one.
    pub added: bool,
}

/// The front of a package, all of it checked. The signature was not: see [`Site::message`].
#[derive(Clone, Copy, Debug)]
pub struct Site<'a> {
    entries: &'a [u8],
    text: &'a [u8],
    whole: usize,
    lines: &'a str,
    list: &'a str,
    names: &'a str,
    other_names: &'a str,
    other_lines: &'a str,
    generation: u64,
    front: &'a [u8],
    digest: [u8; 32],
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    let four: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(four)).ok()
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let eight: [u8; 8] = b.get(at..at.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(eight))
}

fn part(b: &[u8], from: usize, len: usize) -> Option<&[u8]> {
    b.get(from..from.checked_add(len)?)
}

fn zero(b: &[u8], from: usize, to: usize) -> bool {
    b.get(from..to).is_some_and(|z| z.iter().all(|x| *x == 0))
}

/// A path as it stands in a package: decoded, from the root, without a way round it.
pub fn is_path(p: &str) -> bool {
    p.len() <= PATH_MAX && p.starts_with('/') && !p.contains("//") && !p.bytes().any(|b| b < 0x20 || matches!(b, 0x7f | b'?' | b'#' | b'\\'))
        && !p.split('/').any(|s| s == "." || s == "..")
}

/// Whether this path of a package is one of the other website.
pub fn is_other(path: &str) -> bool {
    path.strip_prefix(OTHER).is_some_and(|p| p.starts_with('/'))
}

/// Where a redirect may lead: into this site, or to an https address. It is written into a header as it is.
pub fn is_address(a: &str) -> bool {
    let inside = a.starts_with('/') && !a.starts_with("//");
    let outside = a.strip_prefix("https://").is_some_and(|r| r.starts_with(|c: char| c.is_ascii_alphanumeric()));
    a.len() <= PATH_MAX && (inside || outside) && a.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"' | b'<' | b'>'))
}

pub(crate) fn is_name(n: &str) -> bool {
    !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Header lines for every answer: whole lines, and none that decides how the answer is read.
pub fn are_lines(lines: &str) -> bool {
    if lines.is_empty() {
        return true;
    }
    lines.len() <= LINES_MAX && lines.strip_suffix("\r\n").is_some_and(|all| all.split("\r\n").all(|line| {
        line.split_once(": ").is_some_and(|(name, value)| {
            is_name(name) && !OURS.iter().any(|o| name.eq_ignore_ascii_case(o)) && !value.is_empty() && value.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
        })
    }))
}

/// One line of the list: a type, a path, and whether everything below the path is meant too.
fn listed(line: &str) -> Option<(&str, &str, bool)> {
    let (kind, path) = line.split_once(' ')?;
    let (path, below) = path.strip_suffix('*').map_or((path, false), |folder| (folder, true));
    let known = TYPES.iter().any(|t| t.split(';').next() == Some(kind));
    // a folder, and never the whole website
    let good = is_path(path) && !is_other(path) && !path.contains('*') && (!below || (path.ends_with('/') && path != "/"));
    (known && good).then_some((kind, path, below))
}

/// What a second package may bring: whole lines, each `type path`. `/blog/*` is `/blog/` and everything below it.
pub fn is_list(list: &str) -> bool {
    let good = |all: &str| all.split('\n').count() <= LIST_LINES && all.split('\n').all(|line| listed(line).is_some());
    list.is_empty() || (list.len() <= LIST_MAX && list.strip_suffix('\n').is_some_and(good))
}

/// The names of a website: whole lines, each a host name in small letters, no `*` in it.
pub fn are_names(names: &str) -> bool {
    let part = |p: &str| !p.is_empty() && !p.starts_with('-') && !p.ends_with('-') && p.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    let good = |all: &str| all.split('\n').count() <= NAMES && all.split('\n').all(|n| n.len() <= NAME_MAX && n.contains('.') && n.split('.').all(part));
    names.is_empty() || names.strip_suffix('\n').is_some_and(good)
}

/// How long the front is, from the first [`HEADER`] bytes of a package. It is not checked further than that.
pub fn front(package: &[u8]) -> Option<usize> {
    let head = package.get(..HEADER)?;
    if head.get(..8)? != MAGIC {
        return None;
    }
    u32_at(head, 24)?.checked_mul(ENTRY)?.checked_add(u32_at(head, 28)?)?.checked_add(HEADER)
}

impl<'a> Site<'a> {
    /// Checks all of `front`, which is the first [`front`] bytes of a package.
    pub fn open(front: &'a [u8]) -> Result<Self, Refusal> {
        if self::front(front) != Some(front.len()) {
            return Err(Refusal::Shape);
        }
        if !zero(front, 52, HEADER) {
            return Err(Refusal::Unknown);
        }
        let number = |at| u32_at(front, at).ok_or(Refusal::Shape);
        let (count, lines_len, list_len, names_len, other_len, other_lines_len) = (number(24)?, number(32)?, number(36)?, number(40)?, number(44)?, number(48)?);
        let entries = count.checked_mul(ENTRY).and_then(|n| part(front, HEADER, n)).ok_or(Refusal::Shape)?;
        let text = HEADER.checked_add(entries.len()).and_then(|at| front.get(at..)).ok_or(Refusal::Shape)?;
        let lines = text.get(..lines_len).and_then(|l| core::str::from_utf8(l).ok()).filter(|l| are_lines(l)).ok_or(Refusal::Line)?;
        let list = part(text, lines_len, list_len).and_then(|l| core::str::from_utf8(l).ok()).filter(|l| is_list(l)).ok_or(Refusal::List)?;
        let mut at = lines_len.checked_add(list_len).ok_or(Refusal::Shape)?;
        let mut words = |len| {
            let words = part(text, at, len).and_then(|w| core::str::from_utf8(w).ok());
            at = at.saturating_add(len);
            words
        };
        let names = words(names_len).filter(|n| are_names(n)).ok_or(Refusal::Name)?;
        let other_names = words(other_len).filter(|n| are_names(n)).ok_or(Refusal::Name)?;
        let other_lines = words(other_lines_len).filter(|l| are_lines(l)).ok_or(Refusal::Line)?;
        // two websites have two names, and no name leads to both
        let each = |names: &'a str| names.split_terminator('\n');
        let two = !other_names.is_empty();
        if two && (names.is_empty() || each(names).chain(each(other_names)).count() > NAMES || each(names).any(|n| each(other_names).any(|o| o == n))) {
            return Err(Refusal::Name);
        }
        if !two && !other_lines.is_empty() {
            return Err(Refusal::Line);
        }
        let whole = u64_at(front, 16).and_then(|n| usize::try_from(n).ok()).ok_or(Refusal::Shape)?;
        let generation = u64_at(front, 8).ok_or(Refusal::Shape)?;
        let site = Self { entries, text, whole, lines, list, names, other_names, other_lines, generation, front, digest: Sha256::digest(front).into() };
        let (mut last, mut next) = ("", front.len());
        for i in 0..count {
            let page = site.read(i)?;
            if !is_path(page.path) || page.path <= last || (is_other(page.path) && !two) {
                return Err(Refusal::Path);
            }
            last = page.path;
            if page.kind == Kind::Page {
                // one after the other: no byte that belongs to no page, and none that belongs to two
                if page.at != next {
                    return Err(Refusal::Shape);
                }
                next = next.checked_add(page.len).ok_or(Refusal::Shape)?;
            } else if page.gzip || page.sum != [0; 32] || !is_address(page.to) {
                return Err(Refusal::Address);
            }
        }
        if next != whole {
            return Err(Refusal::Shape);
        }
        Ok(site)
    }

    /// Whether the pages in `package` are the ones that were packed. Takes as long as reading it once.
    pub fn holds(&self, package: &[u8]) -> bool {
        let mut pages = self.pages();
        package.get(self.front.len()..).is_some_and(|p| {
            pages.feed(p);
            pages.done()
        })
    }

    /// The same for a package that comes in pieces.
    pub fn pages(&self) -> Pages<'a> {
        let mut pages = Pages { site: *self, at: 0, left: None, sum: Sha256::new(), good: true };
        pages.turn();
        pages
    }

    /// What is signed, as it is: whoever signs or keeps a record can read what it was.
    pub fn message(&self) -> [u8; MESSAGE] {
        let mut m = [0; MESSAGE];
        let (generation, whole) = (self.generation.to_le_bytes(), (self.whole as u64).to_le_bytes());
        for (to, from) in m.iter_mut().zip(TAG.iter().chain(&generation).chain(&whole).chain(&self.digest)) {
            *to = *from;
        }
        m
    }

    /// Rises with every package, so that an old one cannot be put back.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The names that this website has, the one that it is shown under first ([`first_name`]), then those of the other one in this package, the same. They are
    /// signed with the pages: a package for one website is not shown under the name of another. Without a name it is shown to nobody on a public machine.
    pub fn names(&self) -> impl Iterator<Item = &'a str> {
        self.names.split_terminator('\n').chain(self.other_names.split_terminator('\n'))
    }

    /// The same for one of the two.
    pub(crate) fn names_of(&self, other: bool) -> impl Iterator<Item = &'a str> {
        let names = if other { self.other_names } else { self.names };
        names.split_terminator('\n')
    }

    /// Whether `host` asks for the other website. Any name that is not one of its own is for the first.
    pub(crate) fn asks_other(&self, host: Option<&str>) -> bool {
        host.is_some_and(|h| self.names_of(true).any(|n| n.eq_ignore_ascii_case(h)))
    }

    /// Whether `host` is one of them, in capital letters or small ones.
    pub fn is_for(&self, host: &str) -> bool {
        self.names().any(|n| n.eq_ignore_ascii_case(host))
    }

    /// The front it was opened with.
    pub fn front(&self) -> &'a [u8] {
        self.front
    }

    /// How long the whole package is, as its front says.
    pub fn whole(&self) -> usize {
        self.whole
    }

    pub fn len(&self) -> usize {
        self.entries.len() / ENTRY
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The page number `i`, in the order of the paths.
    pub fn page(&self, i: usize) -> Option<Page<'a>> {
        self.read(i).ok()
    }

    /// The page with exactly this path, as it stands in the package.
    pub fn find(&self, path: &str) -> Option<Page<'a>> {
        self.place(path).map(|(_, page)| page)
    }

    /// The same, and its number.
    fn place(&self, path: &str) -> Option<(usize, Page<'a>)> {
        let (mut low, mut high) = (0usize, self.len());
        while low < high {
            let middle = low.midpoint(high);
            let page = self.page(middle)?;
            match page.path.cmp(path) {
                core::cmp::Ordering::Equal => return Some((middle, page)),
                core::cmp::Ordering::Less => low = middle.checked_add(1)?,
                core::cmp::Ordering::Greater => high = middle,
            }
        }
        None
    }

    pub(crate) fn lines(&self, other: bool) -> &'a str {
        if other { self.other_lines } else { self.lines }
    }

    /// Whether the list allows a second package to bring this page.
    fn allows(&self, page: &Page<'_>) -> bool {
        let kind = page.content_type.split(';').next();
        self.list.split('\n').filter_map(listed).any(|(k, path, below)| kind == Some(k) && if below { page.path.starts_with(path) } else { page.path == path })
    }

    fn entry(&self, i: usize) -> Option<&'a [u8]> {
        part(self.entries, i.checked_mul(ENTRY)?, ENTRY)
    }

    /// Bytes before the first page.
    fn before(&self) -> Option<usize> {
        HEADER.checked_add(self.entries.len())?.checked_add(self.text.len())
    }

    fn read(&self, i: usize) -> Result<Page<'a>, Refusal> {
        let e = self.entry(i).ok_or(Refusal::Shape)?;
        let &[_, _, _, _, l0, l1, kind, gzip, content, lasting, r0, r1, ..] = e else { return Err(Refusal::Shape) };
        if r0 != 0 || r1 != 0 || !zero(e, 20, 32) || gzip > 1 || lasting > 1 {
            return Err(Refusal::Unknown);
        }
        let words = |at, len| part(self.text, at, len).ok_or(Refusal::Shape).and_then(|w| core::str::from_utf8(w).map_err(|_| Refusal::Path));
        let (at, len) = u32_at(e, 12).zip(u32_at(e, 16)).ok_or(Refusal::Shape)?;
        let kind = match kind {
            0 => Kind::Page,
            1 => Kind::Moved,
            2 => Kind::Found,
            _ => return Err(Refusal::Unknown),
        };
        let page = kind == Kind::Page;
        Ok(Page {
            path: words(u32_at(e, 0).ok_or(Refusal::Shape)?, usize::from(u16::from_le_bytes([l0, l1])))?,
            kind,
            gzip: gzip == 1,
            lasting: lasting == 1,
            content_type: TYPES.get(usize::from(content)).ok_or(Refusal::Unknown)?,
            at: if page { self.before().and_then(|b| b.checked_add(at)).ok_or(Refusal::Shape)? } else { 0 },
            len: if page { len } else { 0 },
            sum: e.get(32..64).and_then(|s| s.try_into().ok()).ok_or(Refusal::Shape)?,
            to: if page { "" } else { words(at, len)? },
            added: false,
        })
    }
}

/// A website as visitors see it: the signed package, and what a program on the device has added to it.
#[derive(Clone, Copy, Debug)]
pub struct Served<'a> {
    site: Site<'a>,
    added: Option<Site<'a>>,
}

impl<'a> From<Site<'a>> for Served<'a> {
    fn from(site: Site<'a>) -> Self {
        Self { site, added: None }
    }
}

impl<'a> Served<'a> {
    /// Checks all of `front`, the front of a second package, and serves its pages from now on, before those of the signed one.
    /// After a refusal everything is as it was. Its pages are the caller's to check, with [`Site::pages`] of [`Served::added`].
    pub fn add(&mut self, front: &'a [u8]) -> Result<(), Refusal> {
        if front.len() > ADDED_FRONT_MAX {
            return Err(Refusal::Closed);
        }
        let added = Site::open(front)?;
        let mut good = added.whole <= ADDED_MAX && added.lines.is_empty() && added.list.is_empty() && added.names.is_empty() && added.other_names.is_empty();
        for i in 0..added.len() {
            let page = added.read(i)?;
            // an old address goes on leading where the signed package says
            let leads = self.site.find(page.path).is_some_and(|p| p.kind != Kind::Page);
            good &= page.kind == Kind::Page && !page.lasting && !leads && self.site.allows(&page);
        }
        if !good {
            return Err(Refusal::Closed);
        }
        self.added = Some(added);
        Ok(())
    }

    /// The second package, if there is one.
    pub fn added(&self) -> Option<Site<'a>> {
        self.added
    }

    /// The page with exactly this path, from the second package first.
    pub fn find(&self, path: &str) -> Option<Page<'a>> {
        self.place(path).map(|(_, page)| page)
    }

    /// The same, and its number in the package that it is in.
    pub(crate) fn place(&self, path: &str) -> Option<(usize, Page<'a>)> {
        let added = self.added.and_then(|a| a.place(path)).map(|(n, p)| (n, Page { added: true, ..p }));
        added.or_else(|| self.site.place(path))
    }

    /// The page with this number, in the second package or in the signed one.
    pub(crate) fn page(&self, n: usize, added: bool) -> Option<Page<'a>> {
        if added { self.added?.page(n).map(|p| Page { added: true, ..p }) } else { self.site.page(n) }
    }

    pub(crate) fn lines(&self, other: bool) -> &'a str {
        self.site.lines(other)
    }
}

/// Reads the pages of a package in pieces of any size and compares each page with its sum.
pub struct Pages<'a> {
    site: Site<'a>,
    /// The entry whose page is read now.
    at: usize,
    /// What of this page is still to come. None behind the last one.
    left: Option<usize>,
    sum: Sha256,
    good: bool,
}

impl Pages<'_> {
    /// Goes to the next page that has bytes; an empty one is done at once.
    fn turn(&mut self) {
        while let Some(page) = self.site.page(self.at) {
            if page.kind == Kind::Page {
                match self.left {
                    None if page.len > 0 => {
                        self.left = Some(page.len);
                        return;
                    }
                    Some(left) if left > 0 => return,
                    _ => self.good &= <[u8; 32]>::from(self.sum.finalize_reset()) == page.sum,
                }
            }
            self.left = None;
            self.at = self.at.saturating_add(1);
        }
    }

    /// The next bytes of the package, beginning with the first behind the front. False as soon as something is wrong.
    pub fn feed(&mut self, mut piece: &[u8]) -> bool {
        while self.good && !piece.is_empty() {
            let Some(left) = self.left else {
                self.good = false; // more bytes than pages
                break;
            };
            let (now, later) = piece.split_at(left.min(piece.len()));
            self.sum.update(now);
            self.left = left.checked_sub(now.len());
            piece = later;
            self.turn();
        }
        self.good
    }

    /// Whether every page came, whole and as it was packed.
    pub fn done(self) -> bool {
        self.good && self.left.is_none()
    }
}
