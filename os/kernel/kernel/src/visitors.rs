// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The public website of a cloud machine (ADR 0097 A1): from a visitor's request to the bytes that go out.
//!
//! - **The request is read in a process of its own** (`el0-pages`), with no memory but the front of the package, no network and no system
//!   call. It comes from the kernel's own image, so nobody installs it. It says in six numbers which page the answer is.
//! - **The kernel writes the answer**, from the front that it has proven, and sends the page from the disk. No byte that goes to a visitor comes
//!   from the process (`heqk_site::exchange`), and the last piece of a page goes only if its sum is right (`heqk_site::sending`).
//! - **Only a package that went through [`crate::sitepages::Proving`]** gets here, at each start and after each upload.
//! - **The package says which website it is**: its names are signed with its pages. A request for another name gets 421.
//!
//! Not here: connections, TLS, and how many of them there may be.
use crate::apps::{self, Answer as Ran, Program};
use crate::sitepages::{Proving, Why};
use hal::appabi as abi;
use hal::pagestore::{Checked, Held, Medium, Refusal, Store};
use heqk_site::exchange::{self, SAID};
use heqk_site::{sending::Sending, signed, Served, Site, MISDIRECTED, OUT};

/// Room for the front of a package, with its signatures before it. Two of them: one is served while the next one is proven.
pub const FRONT: usize = signed::PLACE + abi::FRONT_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Not {
    Package(Why),
    Program(apps::Why),
    Store(Refusal),
    /// The package names no website.
    NoName,
    /// The one before it has not ended yet.
    Busy,
}

impl Not {
    /// Whether the package itself is at fault, and may be taken away for it.
    pub fn is_the_package(self) -> bool {
        match self {
            Not::Package(why) => why.is_the_package(),
            Not::Store(why) => why == Refusal::Damaged,
            Not::NoName => true,
            Not::Program(_) | Not::Busy => false,
        }
    }
}

/// The website that is served now.
pub struct Website {
    site: Site<'static>,
    program: Program,
    /// What `site` reads from. It goes back with [`Over::end`], when neither of the two is there any more.
    front: *mut [u8],
}

/// A website that is not served, or not any more: its page server has to end before its memory is free.
pub struct Over {
    program: Option<Program>,
    front: *mut [u8],
}

impl Over {
    /// Its page server ends, and the front is free for the next one. `false`: the server's memory did not come back. Nothing calls it any more,
    /// and it has a copy of the front, so the front is free all the same.
    pub fn end(mut self) -> (&'static mut [u8], bool) {
        let gone = self.program.as_mut().is_none_or(Program::end);
        if let Some(p) = self.program.take().filter(|_| !gone) {
            p.give_up();
        }
        // SAFETY: it came to `Website::open` as the only reference, the site that read from it went when this was made, and this is used up here
        (unsafe { &mut *self.front }, gone)
    }
}

/// What to do with a visitor's connection.
pub enum Say {
    /// The head of the request is not complete: read more of it.
    More,
    /// The page server waits after a fault, or has used its time: ask again with the same request.
    NotNow,
    /// Break the connection off.
    Broken,
    /// A form of the website comes: its first byte is `used` bytes further, and there are `len` of them. Then the answer is [`Website::lead`].
    Form { used: usize, len: usize },
    /// Send `head` bytes of the output, then the page, if there is one. `keep`: then the next request, which begins `used` bytes further.
    Send { head: usize, page: Option<Page>, keep: bool, used: usize },
}

/// A page on its way. Give it back with [`Page::end`], also if the visitor has gone: until then nothing is written over its package.
pub struct Page {
    held: Held,
    sending: Sending,
}

/// A website that is being proven. Nobody sees it yet.
pub struct Coming {
    proving: Proving<'static>,
    c: Checked,
    front: *mut [u8],
}

impl Coming {
    /// Its signatures. `front` has [`FRONT`] bytes, and comes back with [`Over`].
    pub fn begin<M: Medium + ?Sized>(m: &M, c: Checked, front: &'static mut [u8], room: &mut [u8]) -> Result<Self, (Not, Over)> {
        let front: *mut [u8] = front;
        // SAFETY: the only reference; it goes into `proving`, and whoever gives `front` back has nothing any more that reads from it
        match Proving::begin(m, &c, unsafe { &mut *front }, room) {
            Ok(proving) => Ok(Self { proving, c, front }),
            Err(why) => Err((Not::Package(why), Over { program: None, front })),
        }
    }

    /// A piece of its pages. `true`: that was all of it, and [`Website::open`] may have it.
    pub fn step<M: Medium + ?Sized>(&mut self, m: &M, room: &mut [u8]) -> Result<bool, Not> {
        self.proving.step(m, &self.c, room).map_err(Not::Package)
    }

    pub fn version(&self) -> u64 {
        self.c.package().version
    }

    pub fn over(self) -> Over {
        Over { program: None, front: self.front }
    }
}

impl Website {
    /// Starts the page server with the front of a package that is proven to its end, and serves it. One that has just come in is named now, for
    /// this start and the next ones. After an error everything is as it was, and what was served goes on.
    pub fn open<M: Medium + ?Sized>(m: &mut M, store: &mut Store, new: Coming) -> Result<Self, (Not, Over)> {
        let Coming { proving, c, front } = new;
        let over = move |why, program| Err((why, Over { program, front }));
        let site = match proving.done() {
            Ok(site) => site,
            Err(why) => return over(Not::Package(why), None),
        };
        if site.names().next().is_none() {
            return over(Not::NoName, None);
        }
        let program = match apps::page_server(site.front()) {
            Ok(program) => program,
            Err(why) => return over(Not::Program(why), None),
        };
        match store.name(m, c).and_then(|c| store.serve(m, c)) {
            Ok(()) => Ok(Self { site, program, front }),
            Err(why) => over(Not::Store(why), Some(program)),
        }
    }

    pub fn names(&self) -> impl Iterator<Item = &str> + '_ {
        self.site.names()
    }

    /// Whether a connection for `host` is for this website.
    pub fn is_for(&self, host: &str) -> bool {
        self.site.is_for(host)
    }

    /// It is not served any more. Pages of it that are on their way still arrive.
    pub fn over(self) -> Over {
        Over { program: Some(self.program), front: self.front }
    }

    /// How often the page server broke, ran too long or said something that is not so.
    pub fn faults(&self) -> u64 {
        self.program.faults + self.program.wrong
    }

    /// One request of a connection that was made for this website. The head of the answer goes to `out`.
    pub fn ask(&mut self, store: &mut Store, request: &[u8], out: &mut [u8; OUT]) -> Say {
        let request = &request[..request.len().min(exchange::REQUEST_MAX)];
        if heqk_site::host(request).is_some_and(|host| !self.is_for(host)) {
            out[..MISDIRECTED.len()].copy_from_slice(MISDIRECTED);
            return Say::Send { head: MISDIRECTED.len(), page: None, keep: false, used: 0 };
        }
        if let Some(a) = heqk_site::first_name(&Served::from(self.site), request, out) {
            return Say::Send { head: a.head, page: None, keep: a.keep, used: a.used };
        }
        match self.program.call(abi::CMD_PAGE, request) {
            Ran::Out { bytes: 0, more: false } => return Say::More,
            Ran::Out { bytes: SAID, more: false } => {}
            Ran::Out { .. } => return self.lied(),
            Ran::NotNow => return Say::NotNow,
            _ => return Say::Broken,
        }
        let mut said = [0; SAID];
        self.program.output(0, &mut said);
        let Some(a) = exchange::take(&said, &Served::from(self.site), request, out) else { return self.lied() };
        if let Some(len) = a.form {
            return Say::Form { used: a.used, len };
        }
        let page = if a.bytes == 0 {
            None
        } else {
            let Some(sending) = Sending::new(&self.site, a.from, a.bytes) else { return self.lied() };
            let Some(held) = store.hold() else { return Say::Broken };
            Some(Page { held, sending })
        };
        Say::Send { head: a.head, page, keep: a.keep, used: a.used }
    }

    /// The answer to a form, in `out`: how long it is. After it the connection ends.
    #[cfg(feature = "mcserve")]
    pub fn lead(&self, became: heqk_site::form::Became, out: &mut [u8; OUT]) -> Option<usize> {
        heqk_site::form::lead(&Served::from(self.site), became, out).map(|a| a.head)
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
    static mut HEADS: [u8; OUT] = [0; OUT];
    // SAFETY: core 0, once at the start; nothing else knows these two.
    let (front, out) = unsafe { (&mut *core::ptr::addr_of_mut!(FRONTS), &mut *core::ptr::addr_of_mut!(HEADS)) };
    let mut good = true;
    let mut row = |what: &str, ok: bool| {
        good &= ok;
        kprint!("   [P-visitors] {} {}\n", if ok { "ok  " } else { "BAD " }, what);
    };
    let version = c.package().version;
    let opened = Coming::begin(m, c, front, room).and_then(|mut new| loop {
        match new.step(m, room) {
            Ok(false) => {}
            Ok(true) => break Website::open(m, s, new),
            Err(why) => break Err((why, new.over())),
        }
    });
    let mut w = match opened {
        Ok(w) => w,
        Err((why, _)) => {
            kprint!(" [P-visitors] FAIL the website did not open: {:?}\n", why);
            return false;
        }
    };
    /// Asks, and compares what goes out with `page`: the status, whether all of it came, and whether the connection stays open.
    fn get<M: Medium>(w: &mut Website, m: &M, s: &mut Store, request: &[u8], page: &[u8], out: &mut [u8; OUT], room: &mut [u8]) -> Option<(u16, bool, bool)> {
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
    let home = b"GET / HTTP/1.1\r\nHost: site.example.org\r\n\r\n";
    let picture = b"GET /picture.png HTTP/1.1\r\nHost: SITE.example.org:443\r\n\r\n";
    row("the first page, and a picture of 20,000 bytes in pieces", get(&mut w, m, s, home, HOME, out, room) == Some((200, true, true)) && get(&mut w, m, s, picture, PICTURE, out, room) == Some((200, true, true)));
    row("only the head of it", get(&mut w, m, s, b"HEAD /picture.png HTTP/1.1\r\nHost: site.example.org\r\n\r\n", b"", out, room) == Some((200, true, true)));
    row("its names and no other", w.is_for("www.example") && w.is_for("site.example.org") && !w.is_for("control.example") && !w.is_for(""));
    row("under its other name it leads to the first", get(&mut w, m, s, b"GET /picture.png?a=1 HTTP/1.1\r\nHost: www.example\r\n\r\n", b"", out, room) == Some((301, true, true))
        && out.windows(54).any(|o| o == b"\r\nLocation: https://site.example.org/picture.png?a=1\r\n"));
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
    row("it ends, and its memory comes back", { let (front, gone) = w.over().end(); gone && front.len() == FRONT } && apps::lost() == 0);
    kprint!(" [P-visitors] {} a signed website, version {}, read in a process of its own and sent from the disk; {} us a request in emulation\n", if good { "PASS" } else { "FAIL" }, version, us);
    good
}
