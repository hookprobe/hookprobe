// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! heqk's side of the channel, for the tests.
#![allow(dead_code)]
use heqk_idstore::*;
use htp_noise::{initiator_read_msg2, initiator_write_msg1, InitiatorRandomness, KeyPair, ResponderPub, ResponderStatic};
use identity_store::{run, OsEntropy, Store};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

pub fn heqk() -> KeyPair {
    KeyPair::from_seed([5; 32].into())
}
pub fn connector() -> ResponderStatic {
    ResponderStatic::from_seeds(&[1; 32], &[2; 32], &[3; 32])
}

pub fn start<S: Store + 'static>(open: impl Fn() -> S + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    std::thread::spawn(move || run(l, connector(), *heqk().pk, open));
    at
}

pub fn dial(at: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(at).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s
}
pub fn send(s: &mut TcpStream, b: &[u8]) {
    let _ = s.write_all(&[&(b.len() as u16).to_be_bytes(), b].concat());
}
/// `None`: the connector ended the connection.
pub fn receive(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut n = [0; 2];
    s.read_exact(&mut n).ok()?;
    let mut b = vec![0; u16::from_be_bytes(n).into()];
    s.read_exact(&mut b).ok()?;
    Some(b)
}

/// Customers of this run only: a database may keep what earlier runs wrote.
pub fn tenant(n: u8) -> [u8; 16] {
    static RUN: std::sync::OnceLock<[u8; 16]> = std::sync::OnceLock::new();
    let mut t = *RUN.get_or_init(|| {
        let mut r = [0; 16];
        getrandom::getrandom(&mut r).unwrap();
        r
    });
    t[15] = n;
    t
}

pub struct Client {
    pub s: TcpStream,
    pub link: Link,
}
impl Client {
    pub fn with(at: SocketAddr, me: &KeyPair, to: &ResponderPub, hello: &[u8]) -> Option<Client> {
        let mut s = dial(at);
        let random = InitiatorRandomness::from_entropy(&mut OsEntropy).unwrap();
        let (msg1, pending) = initiator_write_msg1(me, to, &random, hello).unwrap();
        send(&mut s, msg1.as_slice());
        let (session, _) = initiator_read_msg2(pending, &receive(&mut s)?).ok()?;
        Some(Client { s, link: Link::new(session) })
    }
    pub fn new(at: SocketAddr) -> Client {
        Self::with(at, &heqk(), &connector().public(), HELLO).unwrap()
    }
    pub fn sealed(&mut self, q: &Request) -> Vec<u8> {
        let (mut plain, mut out) = (vec![0; MAX_REQUEST], vec![0; MAX_REQUEST + TAG]);
        let n = q.encode(&mut plain).unwrap();
        let n = self.link.seal(&plain[..n], &mut out).unwrap();
        out.truncate(n);
        out
    }
    pub fn reply(&mut self) -> Option<Vec<u8>> {
        let b = receive(&mut self.s)?;
        let mut out = vec![0; MAX_REPLY];
        let n = self.link.open(&b, &mut out).unwrap();
        out.truncate(n);
        Some(out)
    }
    pub fn ask(&mut self, q: &Request) -> Vec<u8> {
        let b = self.sealed(q);
        send(&mut self.s, &b);
        self.reply().unwrap()
    }
    pub fn add(&mut self, tenant: u8, number: u64, record: &[u8]) -> Reply<'static> {
        self.append(&Request::Add { tenant: self::tenant(tenant), number, record })
    }
    pub fn log(&mut self, tenant: u8, number: u64, entry: &[u8]) -> Reply<'static> {
        self.append(&Request::Log { tenant: self::tenant(tenant), number, entry })
    }
    fn append(&mut self, q: &Request) -> Reply<'static> {
        match Reply::decode(&self.ask(q)).unwrap() {
            Reply::Kept => Reply::Kept,
            Reply::Taken => Reply::Taken,
            Reply::Gap => Reply::Gap,
            Reply::Unavailable => Reply::Unavailable,
            Reply::Page(_) => panic!("a page for an added record"),
        }
    }
    /// `None` deletes it.
    pub fn name(&mut self, tenant: u8, person: u64, name: Option<&[u8]>) {
        assert!(self.named(tenant, person, name));
    }
    pub fn named(&mut self, tenant: u8, person: u64, name: Option<&[u8]>) -> bool {
        let tenant = self::tenant(tenant);
        let r = self.ask(&name.map_or(Request::DropName { tenant, person }, |name| Request::SetName { tenant, person, name }));
        Reply::decode(&r) == Some(Reply::Kept)
    }
    /// Every name of a customer, page by page.
    pub fn names(&mut self, tenant: u8) -> Vec<(u64, Vec<u8>)> {
        let mut out: Vec<(u64, Vec<u8>)> = vec![];
        loop {
            let r = self.ask(&Request::Names { tenant: self::tenant(tenant), from: out.last().map_or(0, |l| l.0 + 1) });
            let Some(Reply::Page(p)) = Reply::decode(&r) else { panic!("{r:?}") };
            let before = out.len();
            out.extend(p.map(|e| named(e).map(|(n, b)| (n, b.to_vec())).unwrap()));
            if out.len() == before {
                return out;
            }
        }
    }
    /// Every entry of a customer's record, page by page.
    pub fn logged(&mut self, tenant: u8) -> Vec<(u64, Vec<u8>)> {
        let mut out: Vec<(u64, Vec<u8>)> = vec![];
        loop {
            let r = self.ask(&Request::Logged { tenant: self::tenant(tenant), from: out.last().map_or(0, |l| l.0 + 1) });
            let Some(Reply::Page(p)) = Reply::decode(&r) else { panic!("{r:?}") };
            let before = out.len();
            out.extend(p.map(|e| numbered(e).map(|(n, b)| (n, b.to_vec())).unwrap()));
            if out.len() == before {
                return out;
            }
        }
    }
    pub fn last_logged(&mut self, tenant: u8) -> Option<(u64, Vec<u8>)> {
        let r = self.ask(&Request::LastLogged { tenant: self::tenant(tenant) });
        let Some(Reply::Page(mut p)) = Reply::decode(&r) else { panic!("{r:?}") };
        let last = p.next().map(|e| numbered(e).map(|(n, b)| (n, b.to_vec())).unwrap());
        assert_eq!(p.next(), None);
        last
    }
    /// Everything of a customer, page by page. `None`: unavailable.
    pub fn all(&mut self, tenant: u8) -> Option<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = vec![];
        loop {
            let r = self.ask(&Request::Read { tenant: self::tenant(tenant), from: out.len() as u64 + 1 });
            let Some(Reply::Page(p)) = Reply::decode(&r) else { return None };
            let before = out.len();
            out.extend(p.map(<[u8]>::to_vec));
            if out.len() == before {
                return Some(out);
            }
        }
    }
}

/// What every store must do.
pub fn behaves(at: SocketAddr) {
    let mut c = Client::new(at);
    assert_eq!(c.all(1), Some(vec![]));
    assert_eq!((c.add(1, 0, b"zero"), c.add(1, 2, b"two")), (Reply::Gap, Reply::Gap));
    assert_eq!(c.add(1, 1, b"one"), Reply::Kept);
    assert_eq!(c.add(1, 1, b"one"), Reply::Kept); // asked again after a lost answer
    assert_eq!(c.add(1, 1, b"other"), Reply::Taken);
    assert_eq!(c.add(1, u64::MAX, b"far"), Reply::Gap);
    // every byte value survives, up to the longest record, over several pages
    let long: Vec<u8> = (0..MAX_RECORD).map(|i| i as u8).collect();
    let mut want = vec![b"one".to_vec()];
    for n in 2..=90 {
        let r = if n % 9 == 0 { long.clone() } else { vec![n as u8; 150] };
        assert_eq!(c.add(1, n, &r), Reply::Kept);
        want.push(r);
    }
    assert_eq!(c.all(1), Some(want.clone()));
    // another customer has none of it
    assert_eq!(c.all(2), Some(vec![]));
    assert_eq!(c.add(2, 91, b"x"), Reply::Gap);
    // six writers want number 91 at the same time: one gets it
    let won: Vec<Reply> = (0..6u8).map(|i| std::thread::spawn(move || {
        let mut c = Client::new(at);
        loop {
            match c.add(1, 91, &[i + 1; 40]) {
                Reply::Unavailable => {} // the database gave up on a deadlock: ask again
                r => return r,
            }
        }
    })).collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(won.iter().filter(|r| **r == Reply::Kept).count(), 1, "{won:?}");
    assert_eq!(won.iter().filter(|r| **r == Reply::Taken).count(), 5, "{won:?}");
    assert_eq!(c.all(1).map(|a| a.len()), Some(91));
    // names: set, replaced, deleted, one customer's only, over several pages, and never a change
    assert_eq!(c.names(1), []);
    let long: Vec<u8> = (0..MAX_NAME).map(|i| i as u8).collect();
    for n in (1..=150).rev() {
        c.name(1, n, Some(&long));
    }
    c.name(2, 3, Some(b"of another customer"));
    c.name(1, 3, Some(b"new"));
    c.name(1, 3, Some(b"new"));
    c.name(1, 6, None);
    c.name(1, 151, None); // there was none
    let want: Vec<(u64, Vec<u8>)> = (1..=150).filter(|n| *n != 6).map(|n| (n, if n == 3 { b"new".to_vec() } else { long.clone() })).collect();
    assert_eq!(c.names(1), want);
    assert_eq!(c.names(2), [(3, b"of another customer".to_vec())]);
    assert_eq!(c.all(1).map(|a| a.len()), Some(91));
    // the record of who did what: a list of its own, by the same rules
    assert_eq!((c.last_logged(1), c.logged(1)), (None, vec![]));
    assert_eq!((c.log(1, 0, b"zero"), c.log(1, 2, b"two")), (Reply::Gap, Reply::Gap));
    let long: Vec<u8> = (0..MAX_ENTRY).map(|i| i as u8).collect();
    for n in 1..=80 {
        assert_eq!(c.log(1, n, &long[n as usize..]), Reply::Kept);
    }
    assert_eq!((c.log(1, 80, &long[80..]), c.log(1, 80, b"other"), c.log(1, 82, b"far")), (Reply::Kept, Reply::Taken, Reply::Gap));
    assert_eq!(c.logged(1), (1..=80).map(|n| (n, long[n as usize..].to_vec())).collect::<Vec<_>>());
    assert_eq!((c.last_logged(1), c.last_logged(2)), (Some((80, long[80..].to_vec())), None));
    assert_eq!(c.all(1).map(|a| a.len()), Some(91));
}
