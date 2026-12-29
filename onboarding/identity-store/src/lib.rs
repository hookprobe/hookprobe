// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The connector between heqk and the identity database (ADR 0092 D9).
//!
//! heqk cannot speak TLS to a database, so this small program stands next to it: heqk's own encrypted channel on one
//! side, MySQL over TLS on the other. It adds signed changes and reads them back. It holds no key that signs or
//! decrypts them, and its database user can neither change nor delete.
use heqk_idstore::{Link, PageBuilder, Reply, Request, HELLO, MAX_REPLY, MAX_REQUEST, TAG};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{responder_read_msg1_with, responder_write_msg2, ResponderRandomness, ResponderStatic, HS_MSG_MAX};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub mod db;

/// The whole handshake, and one message from its first byte to its last.
const PROMPT: Duration = Duration::from_secs(5);
/// A quiet connection is closed after this. heqk opens a new one when it needs it.
const IDLE: Duration = Duration::from_secs(300);
/// Connections at the same time. heqk needs one, and a second one after a restart.
pub const MOST: usize = 8;

/// The answer of a database to a new record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Added {
    Kept,
    Taken,
    Gap,
}

/// The database did not answer.
#[derive(Debug)]
pub struct Down(pub String);

pub trait Store {
    fn add(&mut self, tenant: &[u8; 16], number: u64, record: &[u8]) -> Result<Added, Down>;
    /// The records from this number on, in order and without a gap, until `take` returns `false`.
    fn read(&mut self, tenant: &[u8; 16], from: u64, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down>;
    /// `None` deletes the name.
    fn set_name(&mut self, tenant: &[u8; 16], person: u64, name: Option<&[u8]>) -> Result<(), Down>;
    /// The names from this person on, by number, until `take` returns `false`. An entry is the person's number and the name.
    fn names(&mut self, tenant: &[u8; 16], from: u64, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down>;
    /// Add to the record of who did what, by the rules of [`Store::add`].
    fn log(&mut self, tenant: &[u8; 16], number: u64, entry: &[u8]) -> Result<Added, Down>;
    /// The entries of the record from this number on, by number, until `take` returns `false`; `None`: only the last one. An
    /// entry is its number and what is in it. Older ones may be deleted, so it need not begin with that number.
    fn logged(&mut self, tenant: &[u8; 16], from: Option<u64>, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down>;
}

pub struct OsEntropy;
impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::getrandom(out).map_err(|_| EntropyError::Unavailable)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

fn bad(why: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, why)
}

/// Fill `buf` before the deadline. A sender of single bytes cannot stretch it.
fn read_all(s: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        match s.read(buf) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// One message: two bytes of length, then the bytes. `wait`: how long the first byte may take.
fn read_message<'a>(s: &mut TcpStream, buf: &'a mut [u8], wait: Duration) -> io::Result<&'a [u8]> {
    let mut len = [0; 2];
    read_all(s, &mut len[..1], Instant::now() + wait)?;
    let deadline = Instant::now() + PROMPT;
    read_all(s, &mut len[1..], deadline)?;
    let body = buf.get_mut(..usize::from(u16::from_be_bytes(len))).ok_or(bad("message too long"))?;
    read_all(s, body, deadline)?;
    Ok(body)
}

fn write_message(s: &mut TcpStream, body: &[u8]) -> io::Result<()> {
    let len = u16::try_from(body.len()).map_err(|_| bad("message too long"))?;
    s.write_all(&[&len.to_be_bytes(), body].concat())
}

fn handshake(s: &mut TcpStream, key: &ResponderStatic, heqk: &[u8; 32]) -> io::Result<Link> {
    let mut buf = [0; HS_MSG_MAX];
    let msg1 = read_message(s, &mut buf, PROMPT)?;
    let pending = responder_read_msg1_with(key, |id| id == heqk, msg1).map_err(|_| bad("handshake refused"))?;
    if pending.payload1.as_slice() != HELLO {
        return Err(bad("another protocol version"));
    }
    let random = ResponderRandomness::from_entropy(&mut OsEntropy).map_err(|_| bad("no randomness"))?;
    let (msg2, session) = responder_write_msg2(pending, &random, &[]).ok_or(bad("handshake failed"))?;
    write_message(s, msg2.as_slice())?;
    Ok(Link::new(session))
}

/// Answer one request into `out`.
fn answer(store: &mut dyn Store, request: &Request, out: &mut [u8]) -> Option<usize> {
    let down = |e: Down| {
        eprintln!("identity-store: database: {}", e.0);
        Reply::Unavailable
    };
    let added = |r| match r {
        Ok(Added::Kept) => Reply::Kept,
        Ok(Added::Taken) => Reply::Taken,
        Ok(Added::Gap) => Reply::Gap,
        Err(e) => down(e),
    };
    let reply = match *request {
        Request::Add { tenant, number, record } => added(store.add(&tenant, number, record)),
        Request::Log { tenant, number, entry } => added(store.log(&tenant, number, entry)),
        Request::SetName { tenant, person, name } => store.set_name(&tenant, person, Some(name)).map_or_else(down, |()| Reply::Kept),
        Request::DropName { tenant, person } => store.set_name(&tenant, person, None).map_or_else(down, |()| Reply::Kept),
        Request::Read { .. } | Request::Names { .. } | Request::LastLogged { .. } | Request::Logged { .. } => {
            let mut page = PageBuilder::new(out)?;
            let mut added = 0u32;
            let mut stopped = false;
            let mut take = |r: &[u8]| {
                stopped = !page.add(r);
                added += u32::from(!stopped);
                !stopped
            };
            let read = match *request {
                Request::Read { tenant, from } => store.read(&tenant, from, &mut take),
                Request::Names { tenant, from } => store.names(&tenant, from, &mut take),
                Request::Logged { tenant, from } => store.logged(&tenant, Some(from), &mut take),
                Request::LastLogged { tenant } => store.logged(&tenant, None, &mut take),
                _ => return None,
            };
            match read {
                // an empty page would say that there are no more
                Ok(()) if stopped && added == 0 => down(Down("what is stored there is not a record".into())),
                Ok(()) => return Some(page.finish()),
                Err(e) => down(e),
            }
        }
    };
    reply.encode(out)
}

/// One connection, until it ends. The database is not touched before heqk has proven itself with a first request.
pub fn serve(mut s: TcpStream, key: &ResponderStatic, heqk: &[u8; 32], store: &mut dyn Store) -> io::Result<()> {
    s.set_write_timeout(Some(PROMPT))?;
    s.set_nodelay(true)?;
    let mut link = handshake(&mut s, key, heqk)?;
    let (mut sealed, mut plain) = (vec![0; MAX_REPLY + TAG], vec![0; MAX_REPLY]);
    // Somebody can repeat a first message of heqk's that they recorded. Only a genuine request earns the long wait.
    let mut wait = PROMPT;
    loop {
        let message = match read_message(&mut s, &mut sealed[..MAX_REQUEST + TAG], wait) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut request = [0; MAX_REQUEST];
        let n = link.open(message, &mut request).ok_or(bad("not the next message of this connection"))?;
        let request = Request::decode(&request[..n]).ok_or(bad("not a request"))?;
        wait = IDLE;
        let n = answer(store, &request, &mut plain).ok_or(bad("reply too long"))?;
        let n = link.seal(&plain[..n], &mut sealed).ok_or(bad("reply too long"))?;
        write_message(&mut s, &sealed[..n])?;
    }
}

/// Accept connections for ever, each with a store of its own.
pub fn run<S: Store>(listener: TcpListener, key: ResponderStatic, heqk: [u8; 32], open: impl Fn() -> S + Send + Sync + 'static) {
    let (key, open, busy) = (Arc::new(key), Arc::new(open), Arc::new(AtomicUsize::new(0)));
    for s in listener.incoming() {
        let Ok(s) = s else {
            // out of file handles, for example: do not turn it into a busy loop
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        if busy.fetch_add(1, Ordering::SeqCst) >= MOST {
            busy.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (key, open) = (key.clone(), open.clone());
        let slot = Slot(busy.clone());
        std::thread::spawn(move || {
            let _slot = slot;
            if let Err(e) = serve(s, &key, &heqk, &mut open()) {
                eprintln!("identity-store: connection ended: {e}");
            }
        });
    }
}

/// Gives its place back, also when the thread panics.
struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
