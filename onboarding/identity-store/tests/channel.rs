// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The channel over real TCP, with a store in memory: what works, and what somebody on the network could try.
mod common;
use common::*;
use heqk_idstore::*;
use htp_noise::{KeyPair, ResponderStatic};
use identity_store::{Added, Down, Store, MOST};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
struct Memory {
    rows: Arc<Mutex<BTreeMap<([u8; 16], u64), Vec<u8>>>>,
    names: Arc<Mutex<BTreeMap<([u8; 16], u64), Vec<u8>>>>,
    entries: Arc<Mutex<BTreeMap<([u8; 16], u64), Vec<u8>>>>,
    calls: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
}
impl Memory {
    fn up(&self) -> Result<(), Down> {
        self.calls.fetch_add(1, SeqCst);
        if self.down.load(SeqCst) { Err(Down("off".into())) } else { Ok(()) }
    }
}
type Rows = BTreeMap<([u8; 16], u64), Vec<u8>>;
fn append(m: &mut Rows, t: &[u8; 16], n: u64, r: &[u8]) -> Result<Added, Down> {
    if let Some(there) = m.get(&(*t, n)) {
        return Ok(if there == r { Added::Kept } else { Added::Taken });
    }
    if n == 0 || (n > 1 && !m.contains_key(&(*t, n - 1))) {
        return Ok(Added::Gap);
    }
    m.insert((*t, n), r.to_vec());
    Ok(Added::Kept)
}
fn give<'a>(rows: impl Iterator<Item = (&'a ([u8; 16], u64), &'a Vec<u8>)>, take: &mut dyn FnMut(&[u8]) -> bool) {
    for ((_, n), r) in rows {
        if !take(&[&n.to_be_bytes()[..], r].concat()) {
            break;
        }
    }
}
impl Store for Memory {
    fn add(&mut self, t: &[u8; 16], n: u64, r: &[u8]) -> Result<Added, Down> {
        self.up()?;
        append(&mut self.rows.lock().unwrap(), t, n, r)
    }
    fn log(&mut self, t: &[u8; 16], n: u64, r: &[u8]) -> Result<Added, Down> {
        self.up()?;
        append(&mut self.entries.lock().unwrap(), t, n, r)
    }
    fn logged(&mut self, t: &[u8; 16], from: Option<u64>, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down> {
        self.up()?;
        let m = self.entries.lock().unwrap();
        let all = m.range((*t, from.unwrap_or(0))..=(*t, u64::MAX));
        if from.is_some() { give(all, take) } else { give(all.rev().take(1), take) }
        Ok(())
    }
    fn read(&mut self, t: &[u8; 16], from: u64, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down> {
        self.up()?;
        for (_, r) in self.rows.lock().unwrap().range((*t, from)..=(*t, u64::MAX)) {
            if !take(r) {
                break;
            }
        }
        Ok(())
    }
    fn set_name(&mut self, t: &[u8; 16], person: u64, name: Option<&[u8]>) -> Result<(), Down> {
        self.up()?;
        let mut m = self.names.lock().unwrap();
        match name {
            Some(name) => m.insert((*t, person), name.to_vec()),
            None => m.remove(&(*t, person)),
        };
        Ok(())
    }
    fn names(&mut self, t: &[u8; 16], from: u64, take: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), Down> {
        self.up()?;
        give(self.names.lock().unwrap().range((*t, from)..=(*t, u64::MAX)), take);
        Ok(())
    }
}
fn memory() -> (std::net::SocketAddr, Memory) {
    let m = Memory::default();
    let m2 = m.clone();
    (start(move || m2.clone()), m)
}

#[test]
fn a_store_in_memory_behaves() {
    behaves(memory().0);
}

#[test]
fn strangers() {
    let (at, m) = memory();
    let me = heqk();
    // a key the connector does not know, a connector heqk does not know, another protocol
    assert!(Client::with(at, &KeyPair::from_seed([6; 32].into()), &connector().public(), HELLO).is_none());
    assert!(Client::with(at, &me, &ResponderStatic::from_seeds(&[1; 32], &[9; 32], &[3; 32]).public(), HELLO).is_none());
    assert!(Client::with(at, &me, &ResponderStatic::from_seeds(&[9; 32], &[2; 32], &[3; 32]).public(), HELLO).is_none());
    assert!(Client::with(at, &me, &connector().public(), b"HQIDST02").is_none());
    for junk in [&[][..], &[0; 1], &[0xff; 4096]] {
        let mut s = dial(at);
        send(&mut s, junk);
        assert!(receive(&mut s).is_none());
    }
    let mut s = dial(at);
    let _ = s.write_all(&[0xff; 2]); // longer than any handshake
    assert!(receive(&mut s).is_none());
    assert_eq!(m.calls.load(SeqCst), 0);
    behaves(at); // and it still works
}

/// Changed, repeated, left out, swapped: the connection ends and nothing is stored.
#[test]
fn on_the_wire() {
    let (at, m) = memory();
    let q = |n| Request::Add { tenant: tenant(1), number: n, record: b"change" };
    let ended = |mut c: Client| assert!(c.reply().is_none());
    let mut c = Client::new(at);
    let good = c.sealed(&q(1));
    for i in 0..good.len() {
        let mut c = Client::new(at);
        let mut b = c.sealed(&q(1));
        b[i] ^= 1;
        send(&mut c.s, &b);
        ended(c);
    }
    assert_eq!(m.calls.load(SeqCst), 0);
    let mut c = Client::new(at); // from another connection
    send(&mut c.s, &good);
    ended(c);
    let mut c = Client::new(at); // the first one left out
    c.sealed(&q(1));
    let b = c.sealed(&q(1));
    send(&mut c.s, &b);
    ended(c);
    assert_eq!(m.calls.load(SeqCst), 0);
    let mut c = Client::new(at); // twice
    let b = c.sealed(&q(1));
    send(&mut c.s, &b);
    assert!(c.reply().is_some());
    send(&mut c.s, &b);
    ended(c);
    assert_eq!(m.calls.load(SeqCst), 1);
    let mut c = Client::new(at); // well sealed, and not a request
    let mut out = [0; 64];
    let n = c.link.seal(&[9; 30], &mut out).unwrap();
    send(&mut c.s, &out[..n]);
    ended(c);
    assert_eq!(m.calls.load(SeqCst), 1);
}

#[test]
fn a_database_that_is_away() {
    let (at, m) = memory();
    let mut c = Client::new(at);
    assert_eq!(c.add(1, 1, b"one"), Reply::Kept);
    m.down.store(true, SeqCst);
    assert_eq!((c.add(1, 2, b"two"), c.all(1)), (Reply::Unavailable, None));
    m.down.store(false, SeqCst);
    assert_eq!(c.add(1, 2, b"two"), Reply::Kept); // the same connection goes on
    // a row that is no record is an error, not the end of the list
    m.rows.lock().unwrap().insert((tenant(1), 3), vec![0; MAX_RECORD + 1]);
    assert_eq!(c.all(1), None);
}

/// Strangers who say nothing, or one byte at a time, lose their place after some seconds.
#[test]
fn slow_strangers() {
    let (at, _) = memory();
    let began = Instant::now();
    let mut slow: Vec<_> = (0..MOST).map(|_| dial(at)).collect();
    std::thread::sleep(Duration::from_millis(200));
    assert!(Client::with(at, &heqk(), &connector().public(), HELLO).is_none()); // full
    while began.elapsed() < Duration::from_secs(12) {
        for s in &mut slow {
            let _ = s.write_all(&[1]);
        }
        std::thread::sleep(Duration::from_millis(500));
        if let Some(mut c) = Client::with(at, &heqk(), &connector().public(), HELLO) {
            assert_eq!(c.add(1, 1, b"one"), Reply::Kept);
            return;
        }
    }
    panic!("no place after {:?}", began.elapsed());
}

/// A handshake alone, such as a recorded one that is sent again, holds a place for some seconds only. heqk, which has
/// sent a request, keeps its connection.
#[test]
fn a_handshake_and_then_nothing() {
    let (at, _) = memory();
    let mut mine = Client::new(at);
    assert_eq!(mine.add(1, 1, b"one"), Reply::Kept);
    let began = Instant::now();
    let _silent: Vec<_> = (1..MOST).map(|_| Client::new(at)).collect();
    assert!(Client::with(at, &heqk(), &connector().public(), HELLO).is_none()); // full
    while Client::with(at, &heqk(), &connector().public(), HELLO).is_none() {
        assert!(began.elapsed() < Duration::from_secs(12), "no place after {:?}", began.elapsed());
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(began.elapsed() > Duration::from_secs(4));
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(mine.add(1, 2, b"two"), Reply::Kept);
}
