// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One request in, one answer out. Every byte of the request comes from a stranger.
use crate::{form, is_name, is_other, Kind, Page, Served, Site, MISSING, OTHER, PATH_MAX};
use core::fmt::Write;
use core::net::IpAddr;

/// The longest head of a request, up to and with its empty line.
pub const HEAD_MAX: usize = 8192;
/// Room for the head of any answer: header lines, a path with every letter written as three, and a question.
pub const OUT: usize = 4608;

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
    /// Only with status 100: nothing is to be sent yet. So many bytes of a form follow the first `used` ones, see [`crate::form`].
    pub form: Option<usize>,
}

struct Request<'r> {
    head_only: bool,
    /// It brings a form of so many bytes.
    form: Option<usize>,
    path: &'r str,
    /// What follows the `?`: where it stands in the request, and how long it is.
    question: (usize, usize),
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

/// What a request is answered with, in numbers alone. Who reads the request says this much and no more: [`head`] writes the answer from
/// the package, so no word of it comes from there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Said {
    pub status: u16,
    /// Bytes of the input that were this request, if the connection may stay open. 0: close it.
    pub used: usize,
    /// The entry that it is about, by its number in its package.
    pub entry: Option<usize>,
    /// It is an entry of the second package.
    pub added: bool,
    /// Only the head was asked for.
    pub head_only: bool,
    /// Where the question stands in the input, and how long it is, for a page that only lacked its slash.
    pub question: (usize, usize),
}

impl Said {
    /// No page, and the end of the connection.
    const fn no(status: u16) -> Self {
        Self { status, used: 0, entry: None, added: false, head_only: false, question: (0, 0) }
    }
}

/// Answers the first request in `input`. `None`: its head is not complete yet, read more.
///
/// `input` may be cut anywhere and may hold the start of the next request.
pub fn answer(site: &Site<'_>, input: &[u8], out: &mut [u8; OUT]) -> Option<Answer> {
    answer_from(&Served::from(*site), input, out)
}

/// The same for a website with a second package. Forms are not taken this way.
pub fn answer_from(site: &Served<'_>, input: &[u8], out: &mut [u8; OUT]) -> Option<Answer> {
    let said = say(site, input)?;
    if said.status == 100 {
        return refuse(out, 405);
    }
    head(site, &said, input, out).or_else(|| refuse(out, 500))
}

/// The first half of [`answer`]: reads the request. `None`: its head is not complete yet.
pub fn say(site: &Served<'_>, input: &[u8]) -> Option<Said> {
    let window = input.get(..HEAD_MAX).unwrap_or(input);
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        // a head that is wrong in its first line is not worth waiting for
        return (window.len() >= HEAD_MAX || !could_become_one(window)).then(|| Said::no(if window.len() >= HEAD_MAX { 431 } else { 400 }));
    };
    Some(match window.get(..end).ok_or(400).and_then(parse) {
        Ok(Request { form: Some(len), host, .. }) if takes_form(site, host) => Said { used: end.saturating_add(4), question: (0, len), ..Said::no(100) },
        Ok(Request { form: Some(_), .. }) => Said::no(405),
        Ok(r) => find(site, &r, if r.keep { end.saturating_add(4) } else { 0 }),
        Err(status) => Said::no(status),
    })
}

/// The second half: writes the head of the answer. Nothing of `said` is believed. Every word comes from the package or from here, but for
/// the question, which the visitor asked and gets back. So whoever says something untrue can show a visitor another page of this
/// website, or none, and never a word of their own. `None`: it is no answer to this request; treat it like a fault.
pub fn head(site: &Served<'_>, said: &Said, input: &[u8], out: &mut [u8; OUT]) -> Option<Answer> {
    let page = match said.entry {
        Some(n) => Some(site.page(n, said.added)?),
        None if said.added => return None,
        None => None,
    };
    if said.used > input.len() {
        return None;
    }
    let asked_for = whole(input).and_then(|(r, _)| r.host);
    let other = site.site.asks_other(asked_for.map(without_port));
    // its path as its visitors know it, and no page of the website that was not asked for
    let path = match page {
        Some(p) if other => p.path.strip_prefix(OTHER).filter(|_| is_other(p.path))?,
        Some(p) if is_other(p.path) => return None,
        Some(p) => p.path,
        None => "",
    };
    let lines = site.lines(other);
    let written = match (said.status, page) {
        (100, None) => {
            let (used, len) = (said.used, said.question.1);
            let asked = input.strip_prefix(b"POST ").and_then(|r| r.strip_prefix(form::SEND.as_bytes())).is_some_and(|r| r.starts_with(b" "));
            let good = asked && used > 0 && len <= form::FORM_MAX && !said.head_only && takes_form(site, asked_for);
            return good.then_some(Answer { status: 100, head: 0, from: 0, bytes: 0, added: false, keep: false, used, form: Some(len) });
        }
        (200 | 304, Some(p)) if p.kind == Kind::Page => send(lines, said, &p, out),
        (404, Some(p)) if p.kind == Kind::Page && path == MISSING => send(lines, said, &p, out),
        (404, None) => nothing(lines, said, out),
        (301, Some(p)) if p.kind == Kind::Moved => lead(lines, said, p.to, "", out),
        (302, Some(p)) if p.kind == Kind::Found => lead(lines, said, p.to, "", out),
        (301, Some(p)) if p.kind == Kind::Page && path.len() > 1 && path.ends_with('/') => {
            let (at, len) = said.question;
            let question = input.get(at..at.checked_add(len)?)?;
            let good = len <= PATH_MAX && question.iter().all(|b| b.is_ascii_graphic() && *b != b'#');
            lead(lines, said, Encoded(path), core::str::from_utf8(question).ok().filter(|_| good)?, out)
        }
        (status, None) if said.used == 0 => return refuse(out, status),
        _ => return None,
    };
    written.ok().or_else(|| refuse(out, 500))
}

fn takes_form(site: &Served<'_>, host: Option<&str>) -> bool {
    form::takes_forms(&site.site) && !site.site.asks_other(host.map(without_port))
}

/// For a connection that was made for one website and asks for another.
pub const MISDIRECTED: &[u8] = b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";

/// Which website the first request in `input` asks for: its `Host`, without the port. `None` if the head is not complete, if
/// [`answer`] refuses it anyway, or if it names none. Compare it without regard to capital letters.
pub fn host(input: &[u8]) -> Option<&str> {
    whole(input)?.0.host.map(without_port)
}

/// Who sends the first request in `input`, as a proxy in front of the machine says it: the one address in its one `CF-Connecting-IP`. Cloudflare
/// refuses a visitor who brings that line along. **Whoever reaches the machine without it, or as another customer of it, can write anything there,** so
/// this is good for counting and for nothing else: no right may ever follow from it.
pub fn visitor(input: &[u8]) -> Option<IpAddr> {
    let (_, end) = whole(input)?;
    let mut said = Lines(input.get(..end)).skip(1).filter_map(|l| {
        let (name, value) = l.split_at_checked(l.iter().position(|b| *b == b':')?)?;
        name.eq_ignore_ascii_case(b"cf-connecting-ip").then_some(value.get(1..).unwrap_or_default())
    });
    let one = said.next().filter(|_| said.next().is_none())?;
    core::str::from_utf8(one.trim_ascii()).ok()?.parse().ok()
}

/// A website is shown under one name, the first of its own in the package. Who asks for it under another one is led to the same address under the
/// first, so that nobody finds every page twice. `None`: no other name was asked for, or it is no good request; [`answer`] it.
pub fn first_name(site: &Served<'_>, input: &[u8], out: &mut [u8; OUT]) -> Option<Answer> {
    let (r, end) = whole(input)?;
    let host = without_port(r.host?);
    let other = site.site.asks_other(Some(host));
    let first = site.site.names_of(other).next()?;
    if r.form.is_some() || host.eq_ignore_ascii_case(first) || !site.site.is_for(host) {
        return None;
    }
    let (at, len) = r.question;
    let question = input.get(at..at.checked_add(len)?).and_then(|q| core::str::from_utf8(q).ok())?;
    let said = Said { used: if r.keep { end.checked_add(4)? } else { 0 }, head_only: r.head_only, ..Said::no(301) };
    lead(site.lines(other), &said, format_args!("https://{first}{}", r.path), question, out).ok().or_else(|| refuse(out, 414))
}

/// The first request, if its head is complete and good, and how long that is without its empty line.
fn whole(input: &[u8]) -> Option<(Request<'_>, usize)> {
    let window = input.get(..HEAD_MAX).unwrap_or(input);
    let end = window.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((parse(window.get(..end)?).ok()?, end))
}

fn without_port(host: &str) -> &str {
    host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(name, _)| name)
}

/// A method in capital letters, as far as it is there.
fn could_become_one(start: &[u8]) -> bool {
    let letters = start.iter().take_while(|b| b.is_ascii_uppercase()).count();
    letters < 16 && start.get(letters).is_none_or(|next| letters > 0 && *next == b' ')
}

/// An answer without a page. It always ends the connection. `None` for a status that no such answer has.
fn refuse(out: &mut [u8; OUT], status: u16) -> Option<Answer> {
    let why = match status {
        400 => "Bad Request",
        405 => "Method Not Allowed\r\nAllow: GET, HEAD",
        403 => "Forbidden",
        406 => "Not Acceptable",
        411 => "Length Required",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        505 => "HTTP Version Not Supported",
        _ => return None,
    };
    written(out, status, format_args!("HTTP/1.1 {status} {why}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"))
}

/// A head without a page, which ends the connection.
pub(crate) fn written(out: &mut [u8; OUT], status: u16, head: core::fmt::Arguments<'_>) -> Option<Answer> {
    let mut o = Out { to: out, len: 0 };
    o.write_fmt(head).ok()?;
    Some(Answer { status, head: o.len, from: 0, bytes: 0, added: false, keep: false, used: 0, form: None })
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
        "POST" if target == form::SEND => false,
        _ => return Err(405),
    };
    let post = method == "POST";
    let (path, question) = target.split_once('?').map_or((target, (0, 0)), |(p, q)| (p, (method.len().saturating_add(p.len()).saturating_add(2), q.len())));
    if !path.starts_with('/') || target.contains('#') {
        return Err(400);
    }
    let mut r = Request { head_only, form: None, path, question, host: None, keep: new, known: None, gzip: true };
    let (mut hosts, mut types, mut typed, mut origin) = (0u8, 0u8, false, None);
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
            r.host = Some(core::str::from_utf8(value).map_err(|_| 400u16)?);
        } else if is("transfer-encoding") {
            return Err(400);
        } else if post && is("content-length") {
            let digits = !value.is_empty() && value.iter().all(u8::is_ascii_digit);
            if !digits || r.form.is_some() {
                return Err(400);
            }
            let len = core::str::from_utf8(value).ok().and_then(|v| v.parse().ok()).filter(|n| *n <= form::FORM_MAX && value.len() <= 5);
            r.form = Some(len.ok_or(413u16)?);
        } else if post && is("origin") {
            if origin.replace(value).is_some() {
                return Err(400);
            }
        } else if post && is("content-type") {
            types = types.saturating_add(1);
            let kind = value.split(|b| *b == b';').next().unwrap_or_default();
            typed = kind.trim_ascii().eq_ignore_ascii_case(b"application/x-www-form-urlencoded");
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
    // a page of another website sends it from its visitors' browsers, each with an address of its own
    let ours = |o: &[u8]| o.strip_prefix(b"https://").is_some_and(|o| r.host.is_some_and(|h| o.eq_ignore_ascii_case(h.as_bytes())));
    if origin.is_some_and(|o| !ours(o)) {
        return Err(403);
    }
    if post && r.form.is_none() {
        return Err(411);
    }
    if post && (types != 1 || !typed) {
        return Err(415);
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

/// `%41` becomes `A`. A path is compared decoded, so that one page has one path. `before` is put in front of it as it is.
fn decode<'b>(before: &str, path: &str, room: &'b mut [u8; PATH_MAX]) -> Result<&'b str, u16> {
    let mut bytes = path.bytes();
    let mut len = before.len();
    room.get_mut(..len).ok_or(414u16)?.copy_from_slice(before.as_bytes());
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

fn find(site: &Served<'_>, r: &Request<'_>, used: usize) -> Said {
    let of = |status, (entry, page): (usize, Page<'_>)| Said { status, used, entry: Some(entry), added: page.added, head_only: r.head_only, question: (0, 0) };
    let mut room = [0u8; PATH_MAX];
    let other = site.site.asks_other(r.host.map(without_port));
    // the pages of the other website are for nobody who asks for this one, whatever the address is
    let place = |path: &str| if other || !is_other(path) { site.place(path) } else { None };
    let path = match decode(if other { OTHER } else { "" }, r.path, &mut room) {
        Ok(p) => p,
        Err(status) => return Said::no(status),
    };
    if let Some(found) = place(path) {
        return match found.1.kind {
            Kind::Page => have(r, &found.1, of(200, found)),
            Kind::Moved => of(301, found),
            Kind::Found => of(302, found),
        };
    }
    // `/blog` is `/blog/`, and what `/old/` leads to, `/old` leads to at once
    let len = path.len();
    if let Some(slash) = room.get_mut(len) {
        *slash = b'/';
        let longer = len.checked_add(1).and_then(|n| room.get(..n)).and_then(|p| core::str::from_utf8(p).ok());
        match longer.and_then(place) {
            // a question can be as long as the whole head; one that does not fit is left out, the page is the same without it
            Some(found) if found.1.kind == Kind::Page => return Said { question: if r.question.1 <= PATH_MAX { r.question } else { (0, 0) }, ..of(301, found) },
            Some(found) => return of(if found.1.kind == Kind::Moved { 301 } else { 302 }, found),
            None => {}
        }
    }
    let missing = if other { decode(OTHER, MISSING, &mut room).ok() } else { Some(MISSING) };
    match missing.and_then(|p| site.place(p)) {
        Some(found) if found.1.kind == Kind::Page => have(r, &found.1, of(404, found)),
        _ => Said { used, head_only: r.head_only, ..Said::no(404) },
    }
}

/// Whether the visitor can read this page, or has it already.
fn have(r: &Request<'_>, page: &Page<'_>, said: Said) -> Said {
    if page.gzip && !r.gzip {
        return Said::no(406);
    }
    let mut wanted = [0u8; 34];
    let tag = write!(Out { to: &mut wanted, len: 0 }, "{}", Tag(&page.sum));
    let known = tag.is_ok() && said.status == 200 && r.known.is_some_and(|k| k == "*" || listed(k.as_bytes(), |item| item.strip_prefix(b"W/").unwrap_or(item) == wanted));
    Said { status: if known { 304 } else { said.status }, ..said }
}

fn finish(mut o: Out<'_>, said: &Said, page: Option<&Page<'_>>) -> Result<Answer, core::fmt::Error> {
    let keep = said.used > 0;
    o.write_str(if keep { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" })?;
    let (from, bytes, added) = page.filter(|_| !said.head_only).map_or((0, 0, false), |p| (p.at, p.len, p.added));
    Ok(Answer { status: said.status, head: o.len, from, bytes, added, keep, used: said.used, form: None })
}

fn nothing(lines: &str, said: &Said, out: &mut [u8; OUT]) -> Result<Answer, core::fmt::Error> {
    let mut o = Out { to: out, len: 0 };
    write!(o, "HTTP/1.1 404 Not Found\r\n{lines}Content-Length: 0\r\n")?;
    finish(o, said, None)
}

/// A path of the package as it is written in an address.
struct Encoded<'p>(&'p str);

impl core::fmt::Display for Encoded<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in self.0.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&b) {
                f.write_char(char::from(b))?;
            } else {
                write!(f, "%{b:02X}")?;
            }
        }
        Ok(())
    }
}

/// To another address. The question of a page that only lacks its slash goes along.
fn lead(lines: &str, said: &Said, to: impl core::fmt::Display, question: &str, out: &mut [u8; OUT]) -> Result<Answer, core::fmt::Error> {
    let mut o = Out { to: out, len: 0 };
    write!(o, "HTTP/1.1 {}\r\n{lines}Location: {to}", if said.status == 301 { "301 Moved Permanently" } else { "302 Found" })?;
    if !question.is_empty() {
        write!(o, "?{question}")?;
    }
    write!(o, "\r\nCache-Control: {SHORT}\r\nContent-Length: 0\r\n")?;
    finish(o, said, None)
}

/// Asked again each time; a store in front may keep it a minute, and show it while it fetches the new one.
const SHORT: &str = "public, max-age=0, s-maxage=60, stale-while-revalidate=300";
const LASTING: &str = "public, max-age=31536000, immutable";

fn send(lines: &str, said: &Said, page: &Page<'_>, out: &mut [u8; OUT]) -> Result<Answer, core::fmt::Error> {
    let mut o = Out { to: out, len: 0 };
    write!(o, "HTTP/1.1 {}\r\n{lines}", match said.status { 200 => "200 OK", 304 => "304 Not Modified", _ => "404 Not Found" })?;
    write!(o, "ETag: {}\r\nCache-Control: {}\r\n", Tag(&page.sum), if page.lasting { LASTING } else { SHORT })?;
    if page.gzip {
        o.write_str("Vary: Accept-Encoding\r\n")?;
    }
    if said.status == 304 {
        return finish(o, said, None);
    }
    write!(o, "Content-Type: {}\r\nContent-Length: {}\r\n", page.content_type, page.len)?;
    if page.gzip {
        o.write_str("Content-Encoding: gzip\r\n")?;
    }
    finish(o, said, Some(page))
}
