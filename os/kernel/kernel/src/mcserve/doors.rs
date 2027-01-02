// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Who comes in at :443 of a cloud machine with a public website (ADR 0097 A1, feature `visitors`): a visitor, or the owner.
//!
//! Every connection comes in at a **door**. Its first message (ClientHello) says in clear which website it wants, before anything is
//! encrypted and before anything costs much. A name that the signed website has: the visitors' side. Any other name, or none: Mission
//! Control, which takes the connection over as it is and sees nothing else of this.
//!
//! **The two sides share no limit.** Visitors have TLS servers of their own ([`crate::tlshost::guests`]), places of their own, and a
//! page server with no memory but the front of the signed package. Mission Control's places are never open to them. What both need is
//! a door, for a moment. So nobody has more than [`WAITING`] doors that wait, all visitors together have [`GUESTS`], and the rest is there for
//! somebody else. When all are taken, the one that has waited longest without saying a name is closed.
//!
//! **Behind a proxy all visitors have the same few addresses,** so there is one limit for new visitors together, and none for each.
use super::*;
use crate::visitors::{Coming, Not, Over, Page, Say, Website, FRONT};
use crate::{clouddisk, messages, tlshost};
use hal::tlsabi::*;
use heqk_site::{exchange::REQUEST_MAX, OUT as HEAD_OUT};

pub(super) const DOORS: usize = GUESTS + WAITING + 8;
/// Visitors at the same time: as many as their TLS servers have places.
const GUESTS: usize = SLOTS * tlshost::HOUSES;
/// Doors that wait for one address: for its first message, or for a place.
const WAITING: usize = 8;
/// From the first packet until it is known who it is and there is a place.
const PATIENCE_MS: i64 = 5_000;
/// For the encryption to begin, and for the head of one request.
const HEAD_MS: i64 = 10_000;
/// Between two requests.
const IDLE_MS: i64 = 15_000;
/// A visitor who takes nothing of a page for so long.
const STALL_MS: i64 = 20_000;
/// What everybody can take of an answer, in bytes a second. Who takes less falls behind, and has to give way.
const PACE: i64 = 8 * 1024;
/// So far behind it is over, and so far if somebody waits for the place.
const BEHIND_MS: i64 = 30_000;
const BEHIND_WANTED_MS: i64 = 5_000;
/// A door that waits, or a visitor who asks nothing, gives way after this time if somebody needs the place.
const GIVE_WAY_MS: i64 = 1_000;
/// New visitors, all together: so many at once, and so many a second.
const BURST: u32 = 64;
const RATE: u32 = 32;
/// One request, and what one record brings behind it.
const IN: usize = REQUEST_MAX + OUT_PLAIN_MAX;
const ROOM: usize = 16 * 1024;

#[derive(Clone, Copy)]
enum Door {
    Free,
    /// Somebody is there and has not said for which website, or there is no place yet. Since when.
    Waiting(i64),
    Guest(usize),
    /// Closed by us: the last bytes are on their way.
    Closing(i64),
}

/// An answer on its way.
struct Out {
    head: usize,
    sent: usize,
    page: Option<Page>,
    keep: bool,
    /// When it began, and how much of it has gone out, head and page.
    began: i64,
    gone: u64,
}

impl Out {
    /// How far its visitor is behind somebody who takes [`PACE`].
    fn behind(&self, now: i64) -> i64 {
        now - self.began - (self.gone as i64 * 1000) / PACE
    }
}

struct Guest {
    door: Option<usize>,
    /// The encryption stands.
    done: bool,
    /// Something came that nobody has looked at.
    news: bool,
    got: usize,
    /// When this wait began: for the handshake, for the next request, for the rest of one.
    since: i64,
    /// When something of the answer last moved.
    moved: i64,
    out: Option<Out>,
    /// A form comes: so many bytes of it are not here yet.
    form: Option<usize>,
}

struct Doors {
    socket: [Option<SocketHandle>; DOORS],
    door: [Door; DOORS],
    guest: [Guest; GUESTS],
    site: Option<Website>,
    /// The one before it, or one that could not be shown, until its page server has ended.
    old: Option<Over>,
    /// The next one, while it is proven, and the session that brought it.
    coming: Option<(Coming, [u8; 4])>,
    /// How long that took until now, and its longest turn, in microseconds.
    took: (u64, u64),
    /// The fronts that no website has. There are two: `site` has one while the next one is proven.
    fronts: [Option<&'static mut [u8]>; 2],
    /// A page of `site` went out whole: nothing older may come back.
    works: bool,
    /// The generation of `site`.
    version: u64,
    tokens: u32,
    filled: i64,
}

static mut ALL_DOORS: Doors = Doors {
    socket: [None; DOORS],
    door: [Door::Free; DOORS],
    guest: [const { Guest { door: None, done: false, news: false, got: 0, since: 0, moved: 0, out: None, form: None } }; GUESTS],
    site: None,
    old: None,
    coming: None,
    took: (0, 0),
    fronts: [None, None],
    works: false,
    version: 0,
    tokens: BURST,
    filled: 0,
};
static mut RX: [[u8; TCP_RX]; DOORS] = [[0; TCP_RX]; DOORS];
static mut TX: [[u8; TCP_TX]; DOORS] = [[0; TCP_TX]; DOORS];
static mut INPUT: [[u8; IN]; GUESTS] = [[0; IN]; GUESTS];
static mut HEADS: [[u8; HEAD_OUT]; GUESTS] = [[0; HEAD_OUT]; GUESTS];
static mut FRONTS: [[u8; FRONT]; 2] = [[0; FRONT]; 2];
static mut DESK: [u8; ROOM] = [0; ROOM];

/// Core 0 only, and never kept over a call from outside.
fn all() -> &'static mut Doors {
    unsafe { &mut *core::ptr::addr_of_mut!(ALL_DOORS) }
}
fn desk() -> &'static mut [u8; ROOM] {
    unsafe { &mut *core::ptr::addr_of_mut!(DESK) }
}

/// Mission Control was asked for under a name of the website: whoever did that is at the wrong side.
pub(super) fn is_website(host: &str) -> bool {
    let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(name, _)| name);
    all().site.as_ref().is_some_and(|w| w.is_for(name))
}

enum Who {
    /// Not all of the first message is there.
    NotYet,
    Visitor,
    Owner,
}

fn who(first: &[u8], site: Option<&Website>) -> Who {
    let Some(site) = site else { return Who::Owner };
    let whole = first.len() >= 5 && first.len() >= 5 + u16::from_be_bytes([first[3], first[4]]) as usize;
    match crate::tlshello::client_hello(first) {
        Some(h) if h.sni_len > 0 => if !h.sni_cut && site.is_for(h.sni_str()) { Who::Visitor } else { Who::Owner },
        // no name in all of it, not a first message at all, or longer than a door holds
        _ if whole || first.len() >= TCP_RX || first.first().is_some_and(|b| *b != 22) => Who::Owner,
        _ => Who::NotYet,
    }
}

/// Encrypts `d` and puts it on its way. `false`: the connection is of no use any more.
fn send(th: &mut tlshost::TlsHost, s: &mut tcp::Socket, g: usize, d: &[u8], secs: u64) -> bool {
    let r = th.call(CMD_SEND, g % SLOTS, d, secs);
    r.status == ST_OK && tls_side::flush_tls(th, s, r.tls_len)
}

impl Doors {
    fn admit(&mut self, now: i64) -> bool {
        let more = now.saturating_sub(self.filled).max(0) as u64 * RATE as u64 / 1000;
        if more > 0 {
            self.tokens = (self.tokens as u64 + more).min(BURST as u64) as u32;
            self.filled = now;
        }
        let ok = self.tokens > 0;
        self.tokens -= ok as u32;
        ok
    }

    /// A free place and its server, which starts with its first visitor. Where there is no memory for a server there are no places.
    fn place(&self) -> Option<(usize, &'static mut tlshost::TlsHost)> {
        (0..GUESTS).filter(|&g| self.guest[g].door.is_none()).find_map(|g| Some((g, tlshost::guests(g)?)))
    }

    /// The visitor's place is free again; what it read from is given back.
    fn leave(&mut self, g: usize) {
        let guest = &mut self.guest[g];
        if let Some(page) = guest.out.take().and_then(|o| o.page) {
            if let Some((store, _)) = clouddisk::website() {
                page.end(store);
            }
        }
        (guest.door, guest.done, guest.news, guest.got) = (None, false, false, 0);
        if guest.form.take().is_some() {
            messages::gone(g);
        }
        unsafe { INPUT[g] = [0; IN] }; // nothing of one visitor is there when the next one comes
    }

    /// The end with a goodbye.
    fn bye(&mut self, d: usize, g: usize, s: &mut tcp::Socket, now: i64, secs: u64) {
        if let Some(th) = tlshost::guests(g) {
            let r = th.call(CMD_CLOSE, g % SLOTS, &[], secs);
            let _ = tls_side::flush_tls(th, s, r.tls_len);
        }
        s.close();
        self.leave(g);
        self.door[d] = Door::Closing(now);
    }

    /// The end without one: a visitor who waits for the rest of a page must not take it for whole.
    fn lost(&mut self, d: usize, g: usize, s: &mut tcp::Socket) {
        if let Some(th) = tlshost::guests(g) {
            let _ = th.call(CMD_CLOSE, g % SLOTS, &[], 0);
        }
        s.abort();
        self.leave(g);
        self.door[d] = Door::Free;
    }

    /// One turn for one visitor.
    fn serve(&mut self, d: usize, g: usize, s: &mut tcp::Socket, now: i64, secs: u64, clock: Option<u64>) {
        let Some(th) = tlshost::guests(g) else { return self.lost(d, g, s) };
        let input = unsafe { &mut *core::ptr::addr_of_mut!(INPUT[g]) };
        let head = unsafe { &mut *core::ptr::addr_of_mut!(HEADS[g]) };
        let mut cipher = [0u8; 2048];
        // nothing more is read while an answer goes out, and never more than one request and a little
        while self.guest[g].out.is_none() && self.guest[g].got < REQUEST_MAX && s.can_recv() {
            let n = s.recv_slice(&mut cipher).unwrap_or(0);
            if n == 0 {
                break;
            }
            let r = th.call(CMD_RECV, g % SLOTS, &cipher[..n], secs);
            let guest = &mut self.guest[g];
            if r.status != ST_OK || !tls_side::flush_tls(th, s, r.tls_len) || guest.got + r.plain_len > IN {
                return self.lost(d, g, s);
            }
            if r.flags & F_HANDSHAKE_DONE != 0 && !guest.done {
                (guest.done, guest.since) = (true, now);
            }
            if r.plain_len > 0 {
                if guest.got == 0 {
                    guest.since = now;
                }
                th.read(OUT_PLAIN_OFF, &mut input[guest.got..guest.got + r.plain_len]);
                guest.got += r.plain_len;
                guest.news = true;
            }
            if r.flags & (F_CLOSED | F_PEER_CLOSED) != 0 {
                return self.bye(d, g, s, now, secs);
            }
        }
        let Some((store, disk)) = clouddisk::website() else { return self.lost(d, g, s) };
        #[cfg(feature = "sitegate")]
        if input.starts_with(b"GET /fault-in-this-server ") {
            th.fault_once();
        }
        let guest = &mut self.guest[g];
        if guest.out.is_none() && guest.news && guest.form.is_none() {
            let Some(site) = self.site.as_mut() else { return self.lost(d, g, s) };
            match site.ask(store, &input[..guest.got], head) {
                Say::NotNow => {}
                Say::More => guest.news = false,
                Say::Broken => return self.lost(d, g, s),
                Say::Form { used, len } => {
                    messages::comes(g, now, heqk_site::visitor(&input[..used]));
                    guest.form = Some(len);
                    input.copy_within(used..guest.got, 0);
                    guest.got -= used;
                    guest.since = now;
                }
                Say::Send { head, page, keep, used } => {
                    guest.out = Some(Out { head, sent: 0, page, keep, began: now, gone: 0 });
                    input.copy_within(used..guest.got, 0);
                    guest.got -= used;
                    (guest.news, guest.moved) = (guest.got > 0, now);
                }
            }
        }
        if let (None, Some(left)) = (&guest.out, guest.form) {
            let n = left.min(guest.got);
            messages::piece(g, &input[..n]);
            (guest.form, guest.got) = (Some(left - n), 0);
            input.fill(0);
            if left == n {
                // what follows it is thrown away: the connection ends after this answer
                let became = messages::whole(g, now, clock);
                let Some(head) = self.site.as_ref().and_then(|site| site.lead(became, head)) else { return self.lost(d, g, s) };
                (guest.form, guest.news, guest.moved) = (None, false, now);
                guest.out = Some(Out { head, sent: 0, page: None, keep: false, began: now, gone: 0 });
            }
        }
        while let Some(out) = guest.out.as_mut() {
            let room = (s.send_capacity() - s.send_queue()).saturating_sub(64);
            let sent = if out.sent < out.head {
                let n = (out.head - out.sent).min(room).min(SEND_CHUNK);
                if n == 0 {
                    break;
                }
                (out.sent, out.gone) = (out.sent + n, out.gone + n as u64);
                send(th, s, g, &head[out.sent - n..out.sent], secs)
            } else if let Some(page) = out.page.as_mut() {
                if room < 1024 {
                    break;
                }
                match page.next(&disk, room.min(SEND_CHUNK), desk()) {
                    Ok(Some(piece)) => {
                        out.gone += piece.len() as u64;
                        send(th, s, g, piece, secs)
                    }
                    Ok(None) => {
                        if let Some(page) = out.page.take() {
                            self.works |= page.version() == self.version;
                            page.end(store);
                        }
                        continue;
                    }
                    Err(why) => {
                        kprint!(" [SITE] a page was broken off: {:?}\n", why);
                        false
                    }
                }
            } else {
                let keep = out.keep;
                guest.out = None;
                guest.since = now;
                if !keep {
                    return self.bye(d, g, s, now, secs);
                }
                break;
            };
            if !sent {
                return self.lost(d, g, s);
            }
            guest.moved = now;
        }
        // they have gone, or they take too long
        let gone = s.state() == tcp::State::CloseWait && !s.can_recv();
        match &guest.out {
            Some(out) if now - guest.moved > STALL_MS || out.behind(now) > BEHIND_MS => self.lost(d, g, s),
            Some(_) => {}
            None if guest.form.is_some() => if gone || now - guest.since > HEAD_MS { self.lost(d, g, s) },
            None if guest.done && guest.got == 0 => if gone || now - guest.since > IDLE_MS { self.bye(d, g, s, now, secs) },
            None if gone && !guest.news || now - guest.since > HEAD_MS => self.lost(d, g, s),
            None => {}
        }
    }

    /// The next website, its signatures first. After an error the one before it is still shown.
    fn begin<M: hal::pagestore::Medium>(&mut self, disk: &M, c: hal::pagestore::Checked) -> Result<Coming, Not> {
        // none is free only as long as the last one has not ended
        let front = self.fronts.iter_mut().find_map(Option::take).ok_or(Not::Busy)?;
        Coming::begin(disk, c, front, desk()).map_err(|(why, over)| {
            self.old = Some(over);
            why
        })
    }

    /// A piece of its pages. `true`: that was all of it.
    fn piece<M: hal::pagestore::Medium>(&mut self, disk: &M, mut new: Coming) -> Result<(Coming, bool), Not> {
        match new.step(disk, desk()) {
            Ok(all) => Ok((new, all)),
            Err(why) => {
                self.old = Some(new.over());
                Err(why)
            }
        }
    }

    /// Shows it from now on.
    fn show<M: hal::pagestore::Medium>(&mut self, disk: &mut M, store: &mut hal::pagestore::Store, new: Coming) -> Result<(), Not> {
        let version = new.version();
        let w = Website::open(disk, store, new).map_err(|(why, over)| {
            self.old = Some(over);
            why
        })?;
        for name in w.names() {
            kprint!(" [SITE] {}: generation {}\n", name, version);
        }
        crate::siteapi::shows(version, w.names());
        self.old = self.site.replace(w).map(Website::over);
        (self.works, self.version) = (false, version);
        Ok(())
    }

    /// What is not shown any more ends, and its front is free. `false`: not yet, and until then no other website can come.
    fn tidy(&mut self) {
        let Some(old) = self.old.take() else { return };
        let (front, gone) = old.end();
        if let Some(place) = self.fronts.iter_mut().find(|f| f.is_none()) {
            *place = Some(front);
        }
        if !gone {
            // a fault of this kernel: said once, never tried again, and the website goes on
            kprint!(" [SITE] WARNING the last page server could not be ended: its memory is lost until the next start\n");
        }
        use arch_aarch64::framefree as ff;
        kprint!(" [SITE] memory: {} pages in use, {} address spaces, {} numbers for them free, {} pages lost\n", ff::stats().in_use, ff::roots(), ff::asid_free(), crate::apps::lost());
    }

    /// What the owner brings, a step at a time.
    fn news(&mut self, now: i64) {
        if core::mem::replace(&mut self.works, false) {
            if let Some((store, mut disk)) = clouddisk::website_writing() {
                let _ = store.worked(&mut disk); // writes once for each website
            }
        }
        self.tidy();
        const DISK: Not = Not::Store(hal::pagestore::Refusal::Disk);
        let from = crate::clock::ticks();
        let (version, session, r) = if let Some((new, session)) = self.coming.take() {
            let version = new.version();
            let Some((_, disk)) = clouddisk::website() else {
                self.old = Some(new.over());
                return crate::siteapi::over(version, Err(DISK), session, now as u64);
            };
            let r = match self.piece(&disk, new) {
                Ok((new, false)) => Ok(Some(new)),
                Ok((new, true)) => match clouddisk::website_writing() {
                    Some((store, mut disk)) => self.show(&mut disk, store, new).map(|()| None),
                    None => {
                        self.old = Some(new.over());
                        Err(DISK)
                    }
                },
                Err(why) => Err(why),
            };
            (version, session, r)
        } else {
            let Some((c, session)) = crate::siteapi::step(desk(), now as u64) else { return };
            self.took = (0, 0);
            let version = c.package().version;
            (version, session, clouddisk::website().map_or(Err(DISK), |(_, disk)| self.begin(&disk, c)).map(Some))
        };
        let us = crate::clock::ticks().wrapping_sub(from) * 1_000_000 / crate::clock::freq().max(1);
        self.took = (self.took.0 + us, self.took.1.max(us));
        match r {
            Ok(Some(new)) => self.coming = Some((new, session)),
            r => {
                kprint!(" [SITE] generation {}: proven in {} ms, at most {} us at a time\n", version, self.took.0 / 1000, self.took.1);
                crate::siteapi::over(version, r.map(|_| ()), session, now as u64);
            }
        }
    }

    /// The website that lies on the data disk, proven from its first byte to its last. One that is not right gives way to the one before it.
    fn open_site(&mut self) {
        if !crate::sitepages::has_key() {
            kprint!(" [SITE] this image has no key for pages: no website\n");
            return; // and nothing on the disk is called wrong for that
        }
        #[cfg(feature = "sitegate")]
        bring_test_site();
        for _ in 0..3 {
            let Some((store, mut disk)) = clouddisk::website() else { return };
            let found = store.table(&disk).map(|t| store.check(&t));
            let why = match found {
                Ok(None) => return kprint!(" [SITE] no website on the data disk yet\n"),
                Err(why) => Not::Store(why),
                Ok(Some(mut check)) => {
                    let whole = loop {
                        match check.step(&disk, desk()) {
                            Ok(Some(c)) => break Ok(c),
                            Ok(None) => {}
                            Err(why) => break Err(Not::Store(why)),
                        }
                    };
                    let shown = whole.and_then(|c| self.begin(&disk, c)).and_then(|mut new| loop {
                        let all;
                        (new, all) = self.piece(&disk, new)?;
                        if all {
                            break self.show(&mut disk, store, new);
                        }
                    });
                    match shown {
                        Ok(()) => return,
                        Err(why) => why,
                    }
                }
            };
            kprint!(" [SITE] the website on the data disk is not shown: {:?}\n", why);
            self.tidy();
            if !why.is_the_package() {
                return;
            }
            let Some((store, mut disk)) = clouddisk::website_writing() else { return };
            if store.failed(&mut disk) != Ok(true) {
                return;
            }
            kprint!(" [SITE] back to the one before it\n");
        }
    }
}

/// A test build only: an empty data disk gets the small website that was signed for this build, as an owner would bring it.
#[cfg(feature = "sitegate")]
fn bring_test_site() {
    let Some((store, mut disk)) = clouddisk::website_writing() else { return };
    if store.table(&disk).map_or(true, |t| store.check(&t).is_some()) {
        return;
    }
    let file = crate::sitepages::TEST_SITE;
    let mut bring = || -> Result<(), hal::pagestore::Refusal> {
        let mut i = store.begin(&mut disk, 1, file.len() as u64)?;
        for piece in file.chunks(4096) {
            i.write(&mut disk, piece)?;
        }
        let mut check = i.finish(&mut disk)?;
        let c = loop {
            if let Some(c) = check.step(&disk, desk())? {
                break c;
            }
        };
        store.name(&mut disk, c).map(|_| ())
    };
    kprint!(" [SITE] the test website is on the disk: {:?}\n", bring());
}

impl McNode {
    /// One turn for all doors, after the turn of Mission Control's own places.
    pub(super) fn doors_service(&mut self, st: &McState, now: i64) {
        if self.handles[CONNS].is_none() {
            return; // no certificate yet
        }
        let t = all();
        if t.socket[0].is_none() {
            for d in 0..DOORS {
                // SAFETY: once, core 0; each pair of buffers goes to one socket for good
                let (rx, tx) = unsafe { (&mut *core::ptr::addr_of_mut!(RX[d]), &mut *core::ptr::addr_of_mut!(TX[d])) };
                let mut s = tcp::Socket::new(tcp::SocketBuffer::new(&mut rx[..]), tcp::SocketBuffer::new(&mut tx[..]));
                reap_dead_peers(&mut s);
                let _ = s.listen(HTTPS_PORT);
                t.socket[d] = Some(self.sockets.add(s));
            }
            // SAFETY: once, core 0; nothing else knows these two
            let [a, b] = unsafe { &mut *core::ptr::addr_of_mut!(FRONTS) };
            t.fronts = [Some(a), Some(b)];
            t.open_site();
        }
        if t.site.is_some() {
            let _ = tlshost::guests(0); // it starts with the website, and says so if it has no certificate
            let anew = tlshost::guests_anew();
            if anew != 0 {
                // they began anew, with another certificate: they know nobody
                for d in 0..DOORS {
                    if let (Door::Guest(g), Some(h)) = (t.door[d], t.socket[d]) {
                        if anew >> (g / SLOTS) & 1 == 1 {
                            t.lost(d, g, self.sockets.get_mut::<tcp::Socket>(h));
                        }
                    }
                }
            }
        }
        let secs = st.epoch_at_ms(now as u64) / 1000;
        let clock = st.clock_synced.then_some(secs);
        messages::turn(now, clock, auth());
        for d in 0..DOORS {
            self.door(t, d, now, secs, clock);
        }
        self.give_way(t, now, secs);
        t.news(now);
    }

    fn door(&mut self, t: &mut Doors, d: usize, now: i64, secs: u64, clock: Option<u64>) {
        let Some(h) = t.socket[d] else { return };
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        if s.state() == tcp::State::TimeWait {
            s.abort();
        }
        if !s.is_open() {
            if let Door::Guest(g) = t.door[d] {
                t.lost(d, g, s);
            }
            let _ = s.listen(HTTPS_PORT);
            t.door[d] = Door::Free;
            return;
        }
        match t.door[d] {
            Door::Free if s.state() == tcp::State::Listen => {}
            Door::Free => {
                t.door[d] = Door::Waiting(now);
                self.in_turn(t, d, now);
            }
            Door::Guest(g) => t.serve(d, g, s, now, secs, clock),
            Door::Closing(since) => if now - since > CLOSE_DRAIN_MS { s.abort() },
            Door::Waiting(since) if now - since > PATIENCE_MS => s.abort(),
            Door::Waiting(_) => match s.state() {
                tcp::State::SynReceived => {}
                tcp::State::Established => {
                    let first = &mut desk()[..TCP_RX];
                    let n = s.peek_slice(first).unwrap_or(0);
                    match who(&first[..n], t.site.as_ref()) {
                        _ if n == 0 => {}
                        Who::NotYet => {}
                        Who::Owner => self.hand_over(t, d, now),
                        Who::Visitor => {
                            if tlshost::guests(0).is_none() {
                                return s.abort();
                            }
                            if t.place().is_none() {
                                return;
                            }
                            if !t.admit(now) {
                                return s.abort();
                            }
                            // one that has just begun anew after a fault opens nothing for a moment: the next one does
                            let opens = |h: usize| {
                                let g = (h * SLOTS..(h + 1) * SLOTS).find(|&g| t.guest[g].door.is_none())?;
                                let r = tlshost::guests(g)?.call(CMD_OPEN, g % SLOTS, &[], secs);
                                (r.status == ST_OK).then_some(g)
                            };
                            let Some(g) = (0..tlshost::HOUSES).find_map(opens) else { return s.abort() };
                            (t.guest[g].door, t.guest[g].since, t.guest[g].moved) = (Some(d), now, now);
                            t.door[d] = Door::Guest(g);
                        }
                    }
                }
                _ => s.abort(), // gone before it said who it is
            },
        }
    }

    /// Whoever comes to `d` has not too many doors that wait. Of more than that the one that has waited longest closes, if it had its time, else this one.
    fn in_turn(&mut self, t: &Doors, d: usize, now: i64) {
        let from = |d: usize| self.sockets.get::<tcp::Socket>(t.socket[d]?).remote_endpoint().map(|e| e.addr);
        let waits = |k: usize| match t.door[k] { Door::Waiting(since) if from(k) == from(d) => Some((since, k)), _ => None };
        if (0..DOORS).filter_map(waits).count() <= WAITING {
            return;
        }
        let first = (0..DOORS).filter_map(waits).min().filter(|(since, _)| now - since >= GIVE_WAY_MS).map_or(d, |(_, k)| k);
        if let Some(h) = t.socket[first] {
            self.sockets.get_mut::<tcp::Socket>(h).abort();
        }
    }

    /// Mission Control takes the connection over: the socket changes places with one that is closed.
    fn hand_over(&mut self, t: &mut Doors, d: usize, now: i64) {
        let free = (0..TLS_N).find(|&k| !self.tls_open[k] && self.handles[CONNS + k].is_some_and(|h| self.sockets.get::<tcp::Socket>(h).state() == tcp::State::Closed));
        let Some(k) = free else { return self.owner_gives_way(now) };
        core::mem::swap(&mut self.handles[CONNS + k], &mut t.socket[d]);
        end_sign_in(CONNS + k, unsafe { &mut (*core::ptr::addr_of_mut!(REQ))[CONNS + k] });
        self.conns[CONNS + k] = Conn::Reading { got: 0, since: 0, served: 0 };
        self.tls_at[k] = [now; 2];
        unsafe { tls_side::RXN[k] = 0 };
        t.door[d] = Door::Free;
    }

    /// Mission Control has no place left: a connection of its own that has asked nothing for a second closes, as in `syn_step`.
    fn owner_gives_way(&mut self, now: i64) {
        let mut pick: Option<(i64, usize, SocketHandle)> = None;
        for k in 0..TLS_N {
            let Some(h) = self.handles[CONNS + k] else { continue };
            let s = self.sockets.get::<tcp::Socket>(h);
            if s.state() != tcp::State::Established {
                return; // one is on its way
            }
            let idle = self.tls_open[k] && self.tls_hs[k] && matches!(self.conns[CONNS + k], Conn::Reading { got: 0, .. })
                && unsafe { tls_side::RXN[k] } == 0 && s.send_queue() == 0 && s.recv_queue() == 0;
            let since = self.tls_at[k][1];
            if idle && now - since >= GIVE_WAY_MS && pick.is_none_or(|(first, ..)| since < first) {
                pick = Some((since, k, h));
            }
        }
        let (Some((_, k, h)), Some(th)) = (pick, tlshost::host()) else { return };
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        let r = th.call(CMD_CLOSE, k, &[], 0);
        let _ = tls_side::flush_tls(th, s, r.tls_len);
        s.close();
        self.tls_open[k] = false;
        self.tls_at[k][1] = now;
        unsafe { tls_side::STATS[5] += 1 };
    }

    /// No door is open: the one that has waited longest closes, and before all others one who has not even answered our first packet, because such an
    /// address can be invented. Else the visitor who has asked nothing for longest. And a visitor who waits for a place gets that of one who asks
    /// nothing, or of the one who is furthest behind with taking a page.
    fn give_way(&mut self, t: &mut Doors, now: i64, secs: u64) {
        let open = self.listens(t);
        let wanted = t.site.is_some() && tlshost::guests(0).is_some() && t.door.iter().any(|d| matches!(d, Door::Waiting(_))) && t.place().is_none();
        if open && !wanted {
            return;
        }
        let waits = |d: &usize| match t.door[*d] { Door::Waiting(since) if now - since >= GIVE_WAY_MS => Some(since), _ => None };
        let answered = |d: &usize| t.socket[*d].is_some_and(|h| self.sockets.get::<tcp::Socket>(h).state() != tcp::State::SynReceived);
        if let Some(d) = (0..DOORS).filter(|d| !open && waits(d).is_some()).min_by_key(|d| (answered(d), waits(d))) {
            if let Some(h) = t.socket[d] {
                self.sockets.get_mut::<tcp::Socket>(h).abort();
            }
            return;
        }
        if t.door.iter().any(|d| matches!(d, Door::Closing(_))) {
            return; // one is on its way
        }
        let idle = |g: &usize| { let g = &t.guest[*g]; g.door.is_some() && g.done && g.out.is_none() && g.form.is_none() && g.got == 0 && now - g.since >= GIVE_WAY_MS };
        let Some(g) = (0..GUESTS).filter(idle).min_by_key(|g| t.guest[*g].since) else {
            let behind = |g: &usize| t.guest[*g].out.as_ref().map_or(0, |o| o.behind(now));
            if let Some(g) = (0..GUESTS).filter(|g| behind(g) > BEHIND_WANTED_MS).max_by_key(behind) {
                if let Some((d, h)) = t.guest[g].door.and_then(|d| Some((d, t.socket[d]?))) {
                    t.lost(d, g, self.sockets.get_mut::<tcp::Socket>(h));
                }
            }
            return;
        };
        if let Some((d, h)) = t.guest[g].door.and_then(|d| Some((d, t.socket[d]?))) {
            t.bye(d, g, self.sockets.get_mut::<tcp::Socket>(h), now, secs);
        }
    }

    /// Whether a new connection finds a door.
    pub(super) fn door_open(&self) -> bool {
        self.listens(all())
    }

    fn listens(&self, t: &Doors) -> bool {
        t.socket.iter().flatten().any(|h| self.sockets.get::<tcp::Socket>(*h).state() == tcp::State::Listen)
    }
}
