// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The web page of an installed program (ADR 0095 D3), all of it that needs no device: what the kernel passes on, what it
//! takes back, the head it writes itself, and the ticket in the address.
//!
//! The page is a stranger to Mission Control. The program learns the method, the path after its own name, and the body.
//! It says a status and a content type from two short lists, how long the body is, and the body. Never a line of the head.
//!
//! **To the program**, [`crate::appabi::CMD_WEB`]: `method u8` (1 GET, 2 POST), `0`, `path u16`, `body u32`, then the path
//! with its question, then the body. **From it**, in the first piece: `status u8` and `type u8` (places in [`STATUS`] and
//! [`TYPES`]), `0 u16`, `length u32`, then the body; further pieces are only body.

/// Before the path and before the body.
pub const HEAD: usize = 8;
pub const GET: u8 = 1;
pub const POST: u8 = 2;

/// What a program may answer. No redirect: it could lead the page elsewhere.
///
/// **A program names a status by its place here, so a new one goes at the end.** The last three came on 2027-01-02. heqk says
/// 503 itself too, so a page cannot tell from it who is busy.
pub const STATUS: [(u16, &str); 11] = [
    (200, "OK"),
    (400, "Bad Request"),
    (403, "Forbidden"),
    (404, "Not Found"),
    (405, "Method Not Allowed"),
    (409, "Conflict"),
    (413, "Content Too Large"),
    (500, "Internal Server Error"),
    (201, "Created"),
    (429, "Too Many Requests"),
    (503, "Service Unavailable"),
];
pub const TYPES: [&str; 12] = [
    "text/html; charset=utf-8",
    "text/css; charset=utf-8",
    "text/javascript; charset=utf-8",
    "application/json",
    "text/plain; charset=utf-8",
    "text/csv; charset=utf-8",
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/svg+xml",
    "font/woff2",
    "application/octet-stream",
];

/// Put a request together. `None`: it does not fit, and is not cut.
pub fn ask(post: bool, path: &str, question: &str, body: &[u8], out: &mut [u8]) -> Option<usize> {
    let mark = !question.is_empty() as usize;
    let p = path.len() + mark + question.len();
    let all = HEAD.checked_add(p)?.checked_add(body.len())?;
    let o = out.get_mut(..all)?;
    let (h, rest) = o.split_at_mut(HEAD);
    (h[0], h[1]) = (if post { POST } else { GET }, 0);
    h[2..4].copy_from_slice(&u16::try_from(p).ok()?.to_le_bytes());
    h[4..].copy_from_slice(&u32::try_from(body.len()).ok()?.to_le_bytes());
    let (a, b) = rest.split_at_mut(p);
    a[..path.len()].copy_from_slice(path.as_bytes());
    if mark == 1 {
        a[path.len()] = b'?';
        a[path.len() + 1..].copy_from_slice(question.as_bytes());
    }
    b.copy_from_slice(body);
    Some(all)
}

/// The program's side of [`ask`]: method, path with its question, body.
pub fn asked(input: &[u8]) -> Option<(u8, &str, &[u8])> {
    let (h, rest) = input.split_first_chunk::<HEAD>()?;
    let (p, b) = (u16::from_le_bytes([h[2], h[3]]) as usize, u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize);
    let path = core::str::from_utf8(rest.get(..p)?).ok()?;
    let body = rest.get(p..)?;
    (matches!(h[0], GET | POST) && h[1] == 0 && path.starts_with('/') && body.len() == b).then_some((h[0], path, body))
}

/// An answer on its way: what its first piece promised, and how much is still to come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: (u16, &'static str),
    pub kind: &'static str,
    pub len: usize,
    left: usize,
}

impl Answer {
    /// Read the first piece. `most`: what the program's right allows. `None`: it broke the rules above.
    pub fn read(piece: &[u8], more: bool, most: usize) -> Option<(Answer, &[u8])> {
        let (h, body) = piece.split_first_chunk::<HEAD>()?;
        let len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]) as usize;
        if h[2] != 0 || h[3] != 0 || len > most {
            return None;
        }
        let mut a = Answer { status: *STATUS.get(h[0] as usize)?, kind: TYPES.get(h[1] as usize)?, len, left: len };
        a.piece(body, more).then_some((a, body))
    }
    /// Another piece came. False: too much, too little, or an end that does not fit. The browser was told the length, so
    /// the connection ends then.
    pub fn piece(&mut self, body: &[u8], more: bool) -> bool {
        let Some(left) = self.left.checked_sub(body.len()) else { return false };
        self.left = left;
        more == (left > 0)
    }
}

/// `/app/<name>/<ticket>/...`: the name, the ticket, and the path the program sees.
pub fn address(path: &str) -> Option<([u8; 16], [u8; 16], &str)> {
    let mut parts = path.strip_prefix("/app/")?.splitn(3, '/');
    let (n, t, rest) = (parts.next()?, parts.next()?, parts.next()?);
    let mut name = [0; 16];
    let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    name.get_mut(..n.len()).filter(|_| (1..16).contains(&n.len()) && n.bytes().all(good))?.copy_from_slice(n.as_bytes());
    let mut ticket = [0; 16];
    if t.len() != 32 {
        return None;
    }
    for (o, d) in ticket.iter_mut().zip(t.as_bytes().chunks_exact(2)) {
        // small letters only: one address for one ticket
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        *o = digit(d[0])? << 4 | digit(d[1])?;
    }
    // with the slash before it
    path.get(path.len() - rest.len() - 1..).map(|p| (name, ticket, p))
}

/// May this request be answered at all? Only one from inside the frame that Mission Control shows: `dest` is the browser's
/// `Sec-Fetch-Dest`. A page of its own (`document`) and a request without the mark are refused, and so is every other
/// place that could show a page.
pub fn in_the_frame(dest: &str) -> bool {
    ["iframe", "script", "style", "image", "font", "empty", "audio", "video"].iter().any(|d| dest.eq_ignore_ascii_case(d))
}

/// The browser's `Sec-Fetch-Dest` in the head of a request. Empty: it is not there, or there twice.
pub fn dest(request: &[u8]) -> &str {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(request.len());
    let mut found = "";
    for l in core::str::from_utf8(&request[..end]).unwrap_or("").split("\r\n").skip(1) {
        match l.split_once(':') {
            Some((k, v)) if k.eq_ignore_ascii_case("sec-fetch-dest") => {
                if !found.is_empty() {
                    return "";
                }
                found = v.trim();
            }
            _ => {}
        }
    }
    found
}

/// Room for the longest head.
pub const HEAD_MAX: usize = 1024;

/// The head of an answer. `host` is the one of the request, checked by the caller to be only a host. `None`: no room.
pub fn head(a: &Answer, host: &str, name: &str, ticket: &[u8; 16], out: &mut [u8]) -> Option<usize> {
    use core::fmt::Write;
    struct To<'a>(&'a mut [u8], usize);
    impl Write for To<'_> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            self.0.get_mut(self.1..self.1 + s.len()).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
            self.1 += s.len();
            Ok(())
        }
    }
    struct Here<'a>(&'a str, &'a str, &'a [u8; 16]);
    impl core::fmt::Display for Here<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            write!(f, "https://{}/app/{}/", self.0, self.1)?;
            self.2.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
            f.write_str("/")
        }
    }
    let (mut w, here) = (To(out, 0), Here(host, name, ticket));
    write!(w, "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n", a.status.0, a.status.1, a.kind, a.len).ok()?;
    // `sandbox` without `allow-same-origin`: the page is a stranger, whatever else goes wrong. It loads from its own address,
    // sends to it, and nowhere else.
    write!(w, "Content-Security-Policy: sandbox allow-scripts allow-forms; default-src {here} 'unsafe-inline' data:; object-src 'none'; child-src 'none'; form-action {here}; base-uri 'none'; frame-ancestors https://{host}\r\n").ok()?;
    // a page without an origin may read this, because only its own address has the ticket
    w.write_str("Access-Control-Allow-Origin: null\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").ok()?;
    Some(w.1)
}

/// A ticket: good for one program and one sign-in.
#[derive(Clone, Copy)]
struct Ticket {
    name: [u8; 16],
    /// Whose sign-in, as the caller names it. Never shown.
    who: [u8; 16],
    ticket: [u8; 16],
    number: u64,
}

/// The tickets that are open, in fixed memory.
pub struct Tickets<const N: usize> {
    t: [Option<Ticket>; N],
    given: u64,
}

impl<const N: usize> Tickets<N> {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Tickets { t: [None; N], given: 0 }
    }
    /// The ticket for this program and this sign-in. A second window gets the same one. When all places are taken the oldest
    /// ticket ends, and its page has to be opened again. `random` must be random.
    pub fn open(&mut self, name: &[u8; 16], who: &[u8; 16], random: [u8; 16]) -> [u8; 16] {
        if let Some(t) = self.t.iter().flatten().find(|t| t.name == *name && t.who == *who) {
            return t.ticket;
        }
        self.given += 1;
        let at = (0..N).min_by_key(|&i| self.t[i].map_or(0, |t| t.number));
        if let Some(slot) = at.and_then(|i| self.t.get_mut(i)) {
            *slot = Some(Ticket { name: *name, who: *who, ticket: random, number: self.given });
        }
        random
    }
    /// Whose it is. The caller still asks whether that sign-in goes on.
    pub fn whose(&self, name: &[u8; 16], ticket: &[u8; 16]) -> Option<[u8; 16]> {
        // every place is compared to its end, so the time says nothing about how much of a guess was right
        self.t.iter().flatten().fold(None, |found, t| {
            let other = t.ticket.iter().zip(ticket).fold(0, |d, (a, b)| d | (a ^ b));
            if core::hint::black_box(other) == 0 && t.name == *name { Some(t.who) } else { found }
        })
    }
    /// End the tickets of a sign-in that is over.
    pub fn signed_out(&mut self, who: &[u8; 16]) {
        self.t.iter_mut().filter(|t| t.is_some_and(|t| t.who == *who)).for_each(|t| *t = None);
    }
    /// End the tickets of a program that is gone or switched off.
    pub fn stopped(&mut self, name: &[u8; 16]) {
        self.t.iter_mut().filter(|t| t.is_some_and(|t| t.name == *name)).for_each(|t| *t = None);
    }
}

#[cfg(test)]
#[path = "appweb_tests.rs"]
mod tests;
