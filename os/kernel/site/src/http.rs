// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One request in, one answer out. Every byte of the request comes from a stranger.
use crate::{is_name, Kind, Page, Served, Site, MISSING, PATH_MAX};
use core::fmt::Write;

/// The longest head of a request, up to and with its empty line.
pub const HEAD_MAX: usize = 8192;
/// Room for the head of any answer.
pub const OUT: usize = 4096;

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    /// Bytes of the head, written to `out`.
    pub head: usize,
    /// Which bytes of the package follow the head: from where, and how many. None for `HEAD` and for an answer without a page.
    pub from: usize,
    pub bytes: usize,
    /// These bytes are in the second package, not in the signed one.
    pub added: bool,
    /// The connection may stay open; else close it after this answer.
    pub keep: bool,
    /// Bytes of the input that were this request. What follows is the next one.
    pub used: usize,
}

struct Request<'r> {
    head_only: bool,
    path: &'r str,
    query: Option<&'r str>,
    host: Option<&'r str>,
    keep: bool,
    known: Option<&'r str>,
    gzip: bool,
}

struct Out<'o> {
    to: &'o mut [u8],
    len: usize,
}

impl Write for Out<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len.checked_add(s.len()).ok_or(core::fmt::Error)?;
        self.to.get_mut(self.len..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

struct Tag<'p>(&'p [u8; 32]);

impl core::fmt::Display for Tag<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("\"")?;
        for b in self.0.iter().take(16) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("\"")
    }
}

/// Answers the first request in `input`. `None`: its head is not complete yet, read more.
///
/// `input` may be cut anywhere and may hold the start of the next request.
pub fn answer(site: &Site<'_>, input: &[u8], out: &mut [u8; OUT]) -> Option<Answer> {
    answer_from(&Served::from(*site), input, out)
}

/// The same for a website with a second package.
pub fn answer_from(site: &Served<'_>, input: &[u8], out: &mut [u8; OUT]) -> Option<Answer> {
    let window = input.get(..HEAD_MAX).unwrap_or(input);
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        // a head that is wrong in its first line is not worth waiting for
        return (window.len() >= HEAD_MAX || !could_become_one(window)).then(|| refuse(out, if window.len() >= HEAD_MAX { 431 } else { 400 }));
    };
    let used = end.saturating_add(4);
    let request = match window.get(..end).ok_or(400).and_then(parse) {
        Ok(r) => r,
        Err(status) => return Some(refuse(out, status)),
    };
    let mut answer = find(site, &request, out).unwrap_or_else(|_| refuse(out, 500));
    if answer.keep {
        answer.used = used;
    }
    Some(answer)
}

/// For a connection that was made for one website and asks for another.
pub const MISDIRECTED: &[u8] = b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";

/// Which website the first request in `input` asks for: its `Host`, without the port. `None` if the head is not complete, if
/// [`answer`] refuses it anyway, or if it names none. Compare it without regard to capital letters.
pub fn host(input: &[u8]) -> Option<&str> {
    let window = input.get(..HEAD_MAX).unwrap_or(input);
    let end = window.windows(4).position(|w| w == b"\r\n\r\n")?;
    let host = parse(window.get(..end)?).ok()?.host?;
    Some(host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(name, _)| name))
}

/// A method in capital letters, as far as it is there.
fn could_become_one(start: &[u8]) -> bool {
    let letters = start.iter().take_while(|b| b.is_ascii_uppercase()).count();
    letters < 16 && start.get(letters).is_none_or(|next| letters > 0 && *next == b' ')
}

/// An answer without a page. It always ends the connection.
fn refuse(out: &mut [u8; OUT], status: u16) -> Answer {
    let why = match status {
        400 => "Bad Request",
        405 => "Method Not Allowed\r\nAllow: GET, HEAD",
        406 => "Not Acceptable",
        413 => "Content Too Large",
        414 => "URI Too Long",
        431 => "Request Header Fields Too Large",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    };
    let mut o = Out { to: out, len: 0 };
    let _ = write!(o, "HTTP/1.1 {status} {why}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
    Answer { status, head: o.len, from: 0, bytes: 0, added: false, keep: false, used: 0 }
}

fn parse(head: &[u8]) -> Result<Request<'_>, u16> {
    let mut lines = Lines(Some(head));
    let first = lines.next().and_then(|l| core::str::from_utf8(l).ok()).ok_or(400u16)?;
    let mut words = first.split(' ');
    let (Some(method), Some(target), Some(version), None) = (words.next(), words.next(), words.next(), words.next()) else { return Err(400) };
    if !is_name(method) || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(400);
    }
    let new = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        v if v.starts_with("HTTP/") => return Err(505),
        _ => return Err(400),
    };
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => return Err(405),
    };
    let (path, query) = target.split_once('?').map_or((target, None), |(p, q)| (p, Some(q)));
    if !path.starts_with('/') || target.contains('#') {
        return Err(400);
    }
    let mut r = Request { head_only, path, query, host: None, keep: new, known: None, gzip: true };
    let mut hosts = 0u8;
    for line in lines {
        let colon = line.iter().position(|b| *b == b':').ok_or(400u16)?;
        let (name, value) = line.split_at_checked(colon).ok_or(400u16)?;
        let name = core::str::from_utf8(name).ok().filter(|n| is_name(n)).ok_or(400u16)?;
        let value = value.get(1..).ok_or(400u16)?.trim_ascii();
        if value.iter().any(|b| matches!(b, 0..=8 | 10..=31 | 127)) {
            return Err(400);
        }
        let is = |n: &str| name.eq_ignore_ascii_case(n);
        if is("host") {
            hosts = hosts.saturating_add(1);
            r.host = core::str::from_utf8(value).ok();
        } else if is("transfer-encoding") {
            return Err(400);
        } else if is("content-length") {
            // a page is asked for without a body. "0" is one too many in front of nothing, and harmless
            if value != b"0" {
                return Err(if value.iter().all(u8::is_ascii_digit) && !value.is_empty() { 413 } else { 400 });
            }
        } else if is("connection") {
            r.keep &= !listed(value, |item| item.eq_ignore_ascii_case(b"close"));
        } else if is("if-none-match") {
            r.known = core::str::from_utf8(value).ok();
        } else if is("accept-encoding") {
            r.gzip = takes_gzip(value);
        }
    }
    if hosts > 1 || (new && hosts == 0) {
        return Err(400);
    }
    Ok(r)
}

/// The lines of a head. A line end is CR LF; a CR or LF alone stays in the line and is refused there.
struct Lines<'r>(Option<&'r [u8]>);

impl<'r> Iterator for Lines<'r> {
    type Item = &'r [u8];
    fn next(&mut self) -> Option<&'r [u8]> {
        let rest = self.0?;
        match rest.windows(2).position(|w| w == b"\r\n") {
            Some(at) => {
                self.0 = at.checked_add(2).and_then(|n| rest.get(n..));
                rest.get(..at)
            }
            None => self.0.take(),
        }
    }
}

fn listed(value: &[u8], is: impl Fn(&[u8]) -> bool) -> bool {
    value.split(|b| *b == b',').any(|item| is(item.trim_ascii()))
}

/// Whether the visitor can read gzip: what is named goes before `*`, and a weight of zero means no.
fn takes_gzip(value: &[u8]) -> bool {
    let weight = |name: &[u8]| {
        value.split(|b| *b == b',').find_map(|item| {
            let mut parts = item.split(|b| *b == b';');
            if !parts.next()?.trim_ascii().eq_ignore_ascii_case(name) {
                return None;
            }
            let zero = parts.map(<[u8]>::trim_ascii).filter_map(|p| p.strip_prefix(b"q=").or_else(|| p.strip_prefix(b"Q=")))
                .any(|q| q.iter().all(|b| matches!(b, b'0' | b'.')));
            Some(!zero)
        })
    };
    weight(b"gzip").or_else(|| weight(b"x-gzip")).or_else(|| weight(b"*")).unwrap_or(false)
}

/// `%41` becomes `A`. A path is compared decoded, so that one page has one path.
fn decode<'b>(path: &str, room: &'b mut [u8; PATH_MAX]) -> Result<&'b str, u16> {
    let mut bytes = path.bytes();
    let mut len = 0usize;
    while let Some(b) = bytes.next() {
        let b = if b == b'%' {
            let mut digit = || bytes.next().and_then(|d| char::from(d).to_digit(16)).and_then(|d| u8::try_from(d).ok());
            let (high, low) = digit().zip(digit()).ok_or(400u16)?;
            match high.wrapping_shl(4) | low {
                0..=31 | 127 => return Err(400),
                d => d,
            }
        } else {
            b
        };
        *room.get_mut(len).ok_or(414u16)? = b;
        len = len.saturating_add(1);
    }
    room.get(..len).and_then(|p| core::str::from_utf8(p).ok()).ok_or(400)
}

fn find(site: &Served<'_>, r: &Request<'_>, out: &mut [u8; OUT]) -> Result<Answer, core::fmt::Error> {
    let mut room = [0u8; PATH_MAX];
    let path = match decode(r.path, &mut room) {
        Ok(p) => p,
        Err(status) => return Ok(refuse(out, status)),
    };
    if let Some(page) = site.find(path) {
        return match page.kind {
            Kind::Page => send(site, r, &page, 200, out),
            Kind::Moved => lead(site, r, 301, page.to, "", out),
            Kind::Found => lead(site, r, 302, page.to, "", out),
        };
    }
    // `/blog` is `/blog/`, and what `/old/` leads to, `/old` leads to at once
    let len = path.len();
    if let Some(slash) = room.get_mut(len) {
        *slash = b'/';
        let longer = len.checked_add(1).and_then(|n| room.get(..n)).and_then(|p| core::str::from_utf8(p).ok());
        match longer.and_then(|p| site.find(p)) {
            Some(Page { kind: Kind::Page, .. }) => return lead(site, r, 301, r.path, "/", out),
            Some(page) => return lead(site, r, if page.kind == Kind::Moved { 301 } else { 302 }, page.to, "", out),
            None => {}
        }
    }
    match site.find(MISSING) {
        Some(page) if page.kind == Kind::Page => send(site, r, &page, 404, out),
        _ => {
            let mut o = Out { to: out, len: 0 };
            write!(o, "HTTP/1.1 404 Not Found\r\n{}Content-Length: 0\r\n", site.lines())?;
            finish(o, r, 404, None)
        }
    }
}

fn finish(mut o: Out<'_>, r: &Request<'_>, status: u16, page: Option<&Page<'_>>) -> Result<Answer, core::fmt::Error> {
    o.write_str(if r.keep { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" })?;
    let (from, bytes, added) = page.filter(|_| !r.head_only).map_or((0, 0, false), |p| (p.at, p.len, p.added));
    Ok(Answer { status, head: o.len, from, bytes, added, keep: r.keep, used: 0 })
}

/// To another address. The question of a page that only lacks its slash goes along.
fn lead(site: &Served<'_>, r: &Request<'_>, status: u16, to: &str, slash: &str, out: &mut [u8; OUT]) -> Result<Answer, core::fmt::Error> {
    let mut o = Out { to: out, len: 0 };
    write!(o, "HTTP/1.1 {status} {}\r\n{}Location: {to}{slash}", if status == 301 { "Moved Permanently" } else { "Found" }, site.lines())?;
    // a question can be as long as the whole head; one that does not fit is left out, the page is the same without it
    if let Some(q) = r.query.filter(|q| !slash.is_empty() && q.len() <= PATH_MAX) {
        write!(o, "?{q}")?;
    }
    write!(o, "\r\nCache-Control: {SHORT}\r\nContent-Length: 0\r\n")?;
    finish(o, r, status, None)
}

/// Asked again each time; a store in front may keep it a minute, and show it while it fetches the new one.
const SHORT: &str = "public, max-age=0, s-maxage=60, stale-while-revalidate=300";
const LASTING: &str = "public, max-age=31536000, immutable";

fn send(site: &Served<'_>, r: &Request<'_>, page: &Page<'_>, status: u16, out: &mut [u8; OUT]) -> Result<Answer, core::fmt::Error> {
    if page.gzip && !r.gzip {
        return Ok(refuse(out, 406));
    }
    let tag = Tag(&page.sum);
    let mut wanted = [0u8; 34];
    let mut w = Out { to: &mut wanted, len: 0 };
    write!(w, "{tag}")?;
    let known = status == 200 && r.known.is_some_and(|k| k == "*" || listed(k.as_bytes(), |item| item.strip_prefix(b"W/").unwrap_or(item) == wanted));
    let status = if known { 304 } else { status };
    let mut o = Out { to: out, len: 0 };
    write!(o, "HTTP/1.1 {}\r\n{}", match status { 200 => "200 OK", 304 => "304 Not Modified", _ => "404 Not Found" }, site.lines())?;
    write!(o, "ETag: {tag}\r\nCache-Control: {}\r\n", if page.lasting { LASTING } else { SHORT })?;
    if page.gzip {
        o.write_str("Vary: Accept-Encoding\r\n")?;
    }
    if known {
        return finish(o, r, status, None);
    }
    write!(o, "Content-Type: {}\r\nContent-Length: {}\r\n", page.content_type, page.len)?;
    if page.gzip {
        o.write_str("Content-Encoding: gzip\r\n")?;
    }
    finish(o, r, status, Some(page))
}
