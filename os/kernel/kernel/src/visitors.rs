// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The public website of a cloud machine (ADR 0097 A1): from a visitor's request to the bytes that go out.
//!
//! - **The request is read in a process of its own** (`el0-pages`), with no memory but the front of the package, no network and no system
//!   call. It comes from the kernel's own image, so nobody installs it. It says which head to send and which page follows.
//! - **The kernel sends the page**, from the disk, and believes nothing: the page has to be one of this package, whole
//!   (`heqk_site::sending`), and its last piece goes only if its sum is right.
//! - **Only a package that went through [`crate::sitepages::proven`]** gets here, at each start and after each upload.
//! - **The package says which website it is**: its names are signed with its pages. A request for another name gets 421.
//!
//! Not here: connections, TLS, and how many of them there may be.
use crate::apps::{self, Answer as Ran, Program};
use crate::sitepages::{proven, Why};
use hal::appabi as abi;
use hal::pagestore::{Checked, Held, Medium, Refusal, Store};
use heqk_site::exchange::{self, ANSWER_MAX};
use heqk_site::{sending::Sending, signed, Site, MISDIRECTED};

static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/el0_pages.elf"));
/// What the page server needs for the longest request and the longest head.
const IO_PAGES: u32 = 5;
/// Room for the front of a package, with its signatures before it. Two of them: one is served while the next one is proven.
pub const FRONT: usize = signed::PLACE + abi::FRONT_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Not {
    Package(Why),
    Program(apps::Why),
    Store(Refusal),
    /// The package names no website.
    NoName,
}

impl Not {
    /// Whether the package itself is at fault, and may be taken away for it.
    pub fn is_the_package(self) -> bool {
        match self {
            Not::Package(why) => why.is_the_package(),
            Not::Store(why) => why == Refusal::Damaged,
            Not::NoName => true,
            Not::Program(_) => false,
        }
    }
}

/// The website that is served now.
pub struct Website {
    site: Site<'static>,
    program: Program,
}

/// What to do with a visitor's connection.
pub enum Say {
    /// The head of the request is not complete: read more of it.
    More,
    /// The page server waits after a fault, or has used its time: ask again with the same request.
    NotNow,
    /// Break the connection off.
    Broken,
    /// Send `head` bytes of the output, then the page, if there is one. `keep`: then the next request, which begins `used` bytes further.
    Send { head: usize, page: Option<Page>, keep: bool, used: usize },
}

/// A page on its way. Give it back with [`Page::end`], also if the visitor has gone: until then nothing is written over its package.
pub struct Page {
    held: Held,
    sending: Sending,
}

impl Website {
    /// Proves the package, starts the page server with its front, and serves it. One that has just come in is named now, for this start and the
    /// next ones. After an error everything is as it was, and what was served goes on. `front` has [`FRONT`] bytes.
    pub fn open<M: Medium + ?Sized>(m: &mut M, store: &mut Store, c: Checked, front: &'static mut [u8], room: &mut [u8]) -> Result<Self, Not> {
        let site = proven(m, &c, front, room).map_err(Not::Package)?;
        if site.names().next().is_none() {
            return Err(Not::NoName);
        }
        let program = apps::built_in(PROGRAM, site.front(), IO_PAGES).map_err(Not::Program)?;
        let mut w = Self { site, program };
        if let Err(why) = store.name(m, c).and_then(|c| store.serve(m, c)) {
            w.end();
            return Err(Not::Store(why));
        }
        Ok(w)
    }

    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        self.site.names()
    }

    /// Whether a connection for `host` is for this website.
    pub fn is_for(&self, host: &str) -> bool {
        self.site.is_for(host)
    }

    /// The page server ends and gives its memory back. `false`: not now, ask again.
    pub fn end(&mut self) -> bool {
        self.program.end()
    }

    /// How often the page server broke, ran too long or said something that is not so.
    pub fn faults(&self) -> u64 {
        self.program.faults + self.program.wrong
    }

    /// One request of a connection that was made for this website. The head of the answer goes to `out`.
    pub fn ask(&mut self, store: &mut Store, request: &[u8], out: &mut [u8; ANSWER_MAX]) -> Say {
        let request = &request[..request.len().min(exchange::REQUEST_MAX)];
        if heqk_site::host(request).is_some_and(|host| !self.is_for(host)) {
            out[..MISDIRECTED.len()].copy_from_slice(MISDIRECTED);
            return Say::Send { head: MISDIRECTED.len(), page: None, keep: false, used: 0 };
        }
        let n = match self.program.call(abi::CMD_PAGE, request) {
            Ran::Out { bytes: 0, more: false } => return Say::More,
            Ran::Out { more: false, .. } => self.program.output(0, out),
            Ran::NotNow => return Say::NotNow,
            _ => return Say::Broken,
        };
        let Some(t) = exchange::take(&out[..n], request.len(), self.site.front().len(), self.site.whole()) else { return self.lied() };
        let (head, keep, used) = (t.head.len(), t.keep, t.used);
        let page = if t.bytes == 0 {
            None
        } else {
            let Some(sending) = Sending::new(&self.site, t.from, t.bytes) else { return self.lied() };
            let Some(held) = store.hold() else { return Say::Broken };
            Some(Page { held, sending })
        };
        out.copy_within(exchange::PLACE..exchange::PLACE + head, 0);
        Say::Send { head, page, keep, used }
    }

    fn lied(&mut self) -> Say {
        let _ = self.program.too_long(); // counted, and it starts again
        Say::Broken
    }
}

impl Page {
    /// The next piece, at most `most` bytes: send all of it. `Ok(None)`: the page is sent. An error: break the connection off; a visitor
    /// who got less than the head said knows that it is not the page. `room` has at least 512 bytes.
    pub fn next<'r, M: Medium + ?Sized>(&mut self, m: &M, most: usize, room: &'r mut [u8]) -> Result<Option<&'r [u8]>, Refusal> {
        let Some((at, n)) = self.sending.next(most.min(room.len())) else { return Ok(None) };
        let piece = self.held.read(m, (signed::PLACE + at) as u64, room)?;
        let piece = &piece[..piece.len().min(n)];
        // an empty piece would be asked for without an end
        if piece.is_empty() || !self.sending.pass(piece) {
            return Err(Refusal::Damaged);
        }
        Ok(Some(piece))
    }

    /// The generation of the website that it belongs to.
    pub fn version(&self) -> u64 {
        self.held.package().version
    }

    pub fn end(self, store: &mut Store) {
        store.release(self.held);
    }
}

/// `[P-visitors]` (feature `scsigate`, QEMU gate only): the signed website of [P-pages-signed] is asked for its pages, from the disk in
/// memory. `s` serves nothing yet; `file` is the package that lies on the disk.
#[cfg(feature = "scsigate")]
pub fn gate<M: Medium>(m: &mut M, s: &mut Store, c: Checked, file: &[u8], room: &mut [u8]) -> bool {
    use hal::pagestore::{HALF, HEAD};
    static HOME: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/www/index.html"));
    static PICTURE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app/www/picture.png"));
    static mut FRONTS: [u8; FRONT] = [0; FRONT];
    static mut HEADS: [u8; ANSWER_MAX] = [0; ANSWER_MAX];
    // SAFETY: core 0, once at the start; nothing else knows these two.
    let (front, out) = unsafe { (&mut *core::ptr::addr_of_mut!(FRONTS), &mut *core::ptr::addr_of_mut!(HEADS)) };
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-visitors] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    let version = c.package().version;
    let mut w = match Website::open(m, s, c, front, room) {
        Ok(w) => w,
        Err(why) => {
            kprint!(" [P-visitors] FAIL the website did not open: {:?}\n", why);
            return false;
        }
    };
    /// Asks, and compares what goes out with `page`: the status, whether all of it came, and whether the connection stays open.
    fn get<M: Medium>(w: &mut Website, m: &M, s: &mut Store, request: &[u8], page: &[u8], out: &mut [u8; ANSWER_MAX], room: &mut [u8]) -> Option<(u16, bool, bool)> {
        let Say::Send { head, page: p, keep, .. } = w.ask(s, request, out) else { return None };
        let status = core::str::from_utf8(out.get(9..12)?).ok()?.parse().ok()?;
        let mut whole = out[..head].ends_with(b"\r\n\r\n");
        let mut at = 0;
        if let Some(mut p) = p {
            whole &= loop {
                match p.next(m, 1400, room) {
                    Ok(Some(piece)) if page.get(at..at + piece.len()) == Some(piece) => at += piece.len(),
                    Ok(None) => break true,
                    _ => break false,
                }
            };
            p.end(s);
        }
        Some((status, whole && at == page.len(), keep))
    }
    let home = b"GET / HTTP/1.1\r\nHost: www.example\r\n\r\n";
    let picture = b"GET /picture.png HTTP/1.1\r\nHost: WWW.example:443\r\n\r\n";
    row("the first page, and a picture of 20,000 bytes in pieces", get(&mut w, m, s, home, HOME, out, room) == Some((200, true, true)) && get(&mut w, m, s, picture, PICTURE, out, room) == Some((200, true, true)));
    row("only the head of it", get(&mut w, m, s, b"HEAD /picture.png HTTP/1.1\r\nHost: www.example\r\n\r\n", b"", out, room) == Some((200, true, true)));
    row("its names and no other", w.is_for("www.example") && w.is_for("site.example.org") && !w.is_for("control.example") && !w.is_for(""));
    row("another website over the same connection", get(&mut w, m, s, b"GET / HTTP/1.1\r\nHost: control.example\r\n\r\n", b"", out, room) == Some((421, true, false)));
    row("a request that changes something", get(&mut w, m, s, b"POST / HTTP/1.1\r\nHost: www.example\r\n\r\n", b"", out, room) == Some((405, true, false)));
    row("half a request", matches!(w.ask(s, b"GET / HTTP/1.1\r\nHost: www.exa", out), Say::More));
    // the disk loses a bit after the start: in the last piece of the picture, then in its first
    let base = [HEAD, HEAD + HALF].into_iter().find(|b| m.read(*b, &mut room[..512]).is_ok() && room[..512] == file[..512]);
    let from = file.windows(PICTURE.len()).position(|p| p == PICTURE);
    let mut lost = base.is_some() && from.is_some();
    if let (Some(base), Some(from)) = (base, from) {
        for byte in [from + PICTURE.len() - 1, from] {
            let lba = base + (byte / 512) as u64;
            let mut turn = |m: &mut M| m.read(lba, &mut room[..512]).is_ok() && { room[byte % 512] ^= 1; m.write(lba, &room[..512]).is_ok() };
            lost &= turn(m);
            lost &= get(&mut w, m, s, picture, PICTURE, out, room).is_some_and(|(status, whole, _)| status == 200 && !whole);
            let mut back = |m: &mut M| m.read(lba, &mut room[..512]).is_ok() && { room[byte % 512] ^= 1; m.write(lba, &room[..512]).is_ok() };
            lost &= back(m);
        }
    }
    row("the disk loses a bit of a page: it never arrives whole", lost);
    row("and with the bit back it does", get(&mut w, m, s, picture, PICTURE, out, room) == Some((200, true, true)));
    let from = crate::clock::ticks();
    let all = (0..50).all(|_| get(&mut w, m, s, home, HOME, out, room) == Some((200, true, true)));
    let us = crate::clock::ticks().wrapping_sub(from) * 1_000_000 / crate::clock::freq().max(1) / 50;
    row("fifty requests in a row, and the page server never broke", all && w.faults() == 0);
    row("it ends, and its memory comes back", w.end() && apps::lost() == 0);
    kprint!(" [P-visitors] {} a signed website, version {}, read in a process of its own and sent from the disk; {} us a request in emulation\n", if good { "PASS" } else { "FAIL" }, version, us);
    good
}
