// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HTP v2 session layer: records, tamper, replay, reordering, key epochs, many sessions on one port, roaming, the
//! tunnel contents, and inputs that must never panic.
use htp_wire::*;

const K1: [u8; 32] = [1; 32];
const K2: [u8; 32] = [2; 32];

fn record(tx: &mut Sender, now: i64, index: u32, msg: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; msg.len() + OVERHEAD];
    d[BODY..BODY + msg.len()].copy_from_slice(msg);
    let n = tx.seal(now, index, &mut d, msg.len()).unwrap();
    d.truncate(n);
    d
}

#[test]
fn a_record_opens_once_and_only_whole() {
    let mut tx = Sender::new(K1, 0, Policy::DEFAULT);
    let mut rx = Receiver::new(K1);
    let d = record(&mut tx, 0, 7, b"hello");
    assert_eq!(Header::decode(&d).unwrap(), Header { kind: Kind::Transport, index: 7 });
    // Every single-bit change anywhere is refused, and refusing changes nothing.
    for i in 0..d.len() * 8 {
        let mut t = d.clone();
        t[i / 8] ^= 1 << (i % 8);
        assert!(rx.open(0, &mut t).is_err(), "bit {i}");
    }
    let mut ok = d.clone();
    assert_eq!(rx.open(0, &mut ok), Ok(5));
    assert_eq!(&ok[BODY..BODY + 5], b"hello");
    let mut again = d.clone();
    assert_eq!(rx.open(0, &mut again), Err(Error::Replay));
    // Under another key: refused.
    let mut other = Receiver::new(K2);
    let mut t = d.clone();
    assert_eq!(other.open(0, &mut t), Err(Error::Auth));
}

#[test]
fn reordering_inside_the_window_passes_and_replays_do_not() {
    let mut tx = Sender::new(K1, 0, Policy::DEFAULT);
    let mut rx = Receiver::new(K1);
    let recs: Vec<_> = (0..1000u32).map(|i| record(&mut tx, 0, 1, &i.to_le_bytes())).collect();
    // Deliver 0..1000 in blocks of 64, each block reversed: every record within 448 of the newest.
    let mut order: Vec<usize> = vec![];
    for b in (0..1000usize).collect::<Vec<_>>().chunks(64) {
        order.extend(b.iter().rev());
    }
    for &i in &order {
        let mut d = recs[i].clone();
        assert_eq!(rx.open(0, &mut d), Ok(4), "record {i}");
    }
    for &i in &[0usize, 500, 999] {
        let mut d = recs[i].clone();
        assert_eq!(rx.open(0, &mut d), Err(Error::Replay), "replay {i}");
    }
    // A record far below the window is refused without being opened.
    let mut tx2 = Sender::new(K1, 0, Policy::DEFAULT);
    let old = record(&mut tx2, 0, 1, b"x");
    let mut rx2 = Receiver::new(K1);
    for _ in 0..600 {
        let mut d = record(&mut tx2, 0, 1, b"y");
        rx2.open(0, &mut d).unwrap();
    }
    let mut d = old;
    assert_eq!(rx2.open(0, &mut d), Err(Error::Replay));
}

#[test]
fn key_epochs_move_one_way_and_the_old_one_is_kept_briefly() {
    let pol = Policy { max_records: 10, max_bytes: u64::MAX, max_ms: i64::MAX };
    let mut tx = Sender::new(K1, 0, pol);
    let mut rx = Receiver::new(K1);
    let recs: Vec<_> = (0..35u32).map(|i| record(&mut tx, 0, 1, &i.to_le_bytes())).collect();
    assert_eq!(tx.epoch(), 3);
    // Epoch 1's first record arrives before epoch 0's last: both pass.
    for i in [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 9] {
        let mut d = recs[i].clone();
        assert_eq!(rx.open(1_000, &mut d), Ok(4), "record {i}");
    }
    assert_eq!(rx.epoch(), 1);
    // Skip to epoch 3 (all of epoch 2 lost): followed.
    let mut d = recs[30].clone();
    assert_eq!(rx.open(2_000, &mut d), Ok(4));
    assert_eq!(rx.epoch(), 3);
    // The epoch it was using (1) is kept for the grace window, then refused; the skipped epoch 2 is never opened.
    let mut d = recs[20].clone();
    assert_eq!(rx.open(2_000, &mut d), Err(Error::Stale));
    let mut d = recs[11].clone();
    assert_eq!(rx.open(2_000 + GRACE_MS - 1, &mut d), Ok(4));
    let mut d = recs[11].clone();
    assert_eq!(rx.open(2_000 + GRACE_MS - 1, &mut d), Err(Error::Replay));
    let mut d = recs[12].clone();
    assert_eq!(rx.open(2_000 + GRACE_MS, &mut d), Err(Error::Stale));
    // A forged record claiming a later epoch moves nothing.
    let mut f = recs[31].clone();
    let seq = (5u64 << 32) | 1;
    f[HEADER..BODY].copy_from_slice(&seq.to_le_bytes());
    assert_eq!(rx.open(9_000, &mut f), Err(Error::Auth));
    assert_eq!(rx.epoch(), 3);
    let mut d = recs[31].clone();
    assert_eq!(rx.open(9_000, &mut d), Ok(4));
    // More than MAX_SKIP epochs ahead: refused.
    let mut tx2 = Sender::new(K1, 0, pol);
    let far: Vec<_> = (0..(MAX_SKIP as usize + 2) * 10 + 1).map(|i| record(&mut tx2, 0, 1, &(i as u32).to_le_bytes())).collect();
    let mut rx2 = Receiver::new(K1);
    let mut d = far.last().unwrap().clone();
    assert_eq!(rx2.open(0, &mut d), Err(Error::Stale));
}

#[test]
fn an_unarmed_sender_stops_instead_of_wrapping() {
    let pol = Policy { max_records: u32::MAX, max_bytes: u64::MAX, max_ms: i64::MAX };
    let mut tx = Sender::new(K1, 0, pol);
    tx.armed = false;
    // Too slow to send 2^32 records; the rule is the same at any index, so check its two sides by time instead.
    let pol2 = Policy { max_records: u32::MAX, max_bytes: u64::MAX, max_ms: 10 };
    let mut tx2 = Sender::new(K1, 0, pol2);
    tx2.armed = false;
    record(&mut tx2, 100, 1, b"a");
    assert_eq!(tx2.epoch(), 0, "unarmed: no rekey");
    tx2.armed = true;
    record(&mut tx2, 100, 1, b"a");
    assert_eq!(tx2.epoch(), 1);
    record(&mut tx, 0, 1, b"a");
    assert_eq!(tx.epoch(), 0);
}

#[test]
fn one_port_many_sessions_found_by_index_and_roaming_needs_a_verified_record() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Addr(u32);
    let mut slots: Vec<Option<Session<Addr>>> = (0..64).map(|_| None).collect();
    let mut node = Table::new(&mut slots);
    let mut phones = vec![];
    for p in 0..50u32 {
        // Keys differ per session; the node's index for phone p is 1000 + p.
        let k_up = [p as u8 + 10; 32];
        let k_down = [p as u8 + 100; 32];
        node.insert(Session::new(1000 + p, 5000 + p, k_down, k_up, Addr(p), 0)).unwrap();
        phones.push(Session::new(5000 + p, 1000 + p, k_up, k_down, Addr(9999), 0));
    }
    assert_eq!(node.insert(Session::new(1003, 1, K1, K1, Addr(0), 0)).err(), Some(Error::Table), "index taken");
    assert_eq!(node.insert(Session::new(0, 1, K1, K1, Addr(0), 0)).err(), Some(Error::Table), "index 0");
    for (p, ph) in phones.iter_mut().enumerate() {
        let msg = format!("phone {p}");
        let mut d = vec![0u8; msg.len() + OVERHEAD];
        d[BODY..BODY + msg.len()].copy_from_slice(msg.as_bytes());
        let n = ph.seal(1, &mut d, msg.len()).unwrap();
        let r = node.receive(1, Addr(p as u32), &mut d[..n]).unwrap();
        assert_eq!(r.slot, p);
        assert!(!r.roamed);
        assert_eq!(&d[BODY..BODY + r.len], msg.as_bytes());
    }
    // Phone 7 moves from Wi-Fi to cellular: its next record moves the session.
    let ph = &mut phones[7];
    let mut d = vec![0u8; 3 + OVERHEAD];
    d[BODY..BODY + 3].copy_from_slice(b"new");
    let n = ph.seal(2, &mut d, 3).unwrap();
    let good = d[..n].to_vec();
    // A forged copy from an attacker's address first: refused, the session does not move.
    let mut forged = good.clone();
    forged[BODY] ^= 1;
    assert_eq!(node.receive(2, Addr(666), &mut forged), Err(Error::Auth));
    assert_eq!(node.get_mut(7).unwrap().addr, Addr(7));
    // A replay of an earlier genuine record from another address: refused, no move.
    let mut g = good.clone();
    let r = node.receive(2, Addr(777), &mut g).unwrap();
    assert!(r.roamed);
    assert_eq!(node.get_mut(7).unwrap().addr, Addr(777));
    let mut replay = good.clone();
    assert_eq!(node.receive(3, Addr(666), &mut replay), Err(Error::Replay));
    assert_eq!(node.get_mut(7).unwrap().addr, Addr(777));
    // A record for an index nobody has.
    let mut d = good.clone();
    d[4..8].copy_from_slice(&424242u32.to_le_bytes());
    assert_eq!(node.receive(3, Addr(1), &mut d), Err(Error::NoSession));
    // Changing the index to another session's: the header is bound to the record, so it fails there.
    let mut d = good.clone();
    d[4..8].copy_from_slice(&1008u32.to_le_bytes());
    assert_eq!(node.receive(3, Addr(1), &mut d), Err(Error::Auth));
    node.remove(7);
    let mut d = good;
    assert_eq!(node.receive(4, Addr(777), &mut d), Err(Error::NoSession));
}

#[test]
fn keepalives_are_due_after_25_seconds_of_silence() {
    let mut s: Session<u8> = Session::new(1, 2, K1, K2, 0, 0);
    assert!(!s.keepalive_due(KEEPALIVE_MS - 1));
    assert!(s.keepalive_due(KEEPALIVE_MS));
    let mut d = [0u8; 1 + OVERHEAD];
    let n = Inner::Keepalive.write(&mut d[BODY..]).unwrap();
    s.seal(KEEPALIVE_MS, &mut d, n).unwrap();
    assert!(!s.keepalive_due(KEEPALIVE_MS + 1));
}

#[test]
fn the_tunnel_carries_only_whole_ip_packets_and_control() {
    let mut v4 = [0u8; 28];
    v4[0] = 0x45;
    v4[2..4].copy_from_slice(&28u16.to_be_bytes());
    let mut v6 = [0u8; 48];
    v6[0] = 0x60;
    v6[4..6].copy_from_slice(&8u16.to_be_bytes());
    for (inner, ok) in [(Inner::Ip(&v4), true), (Inner::Ip(&v6), true), (Inner::Keepalive, true), (Inner::Control(&[0xa0]), true), (Inner::Storage(&[1, 2, 3]), true)] {
        let mut b = [0u8; 64];
        let n = inner.write(&mut b).unwrap();
        assert_eq!(Inner::parse(&b[..n]).is_ok(), ok);
        assert_eq!(Inner::parse(&b[..n]).unwrap(), inner);
    }
    // A length field that disagrees, a truncated packet, an unknown version or type, a keepalive with bytes.
    let mut bad4 = v4;
    bad4[2..4].copy_from_slice(&29u16.to_be_bytes());
    let mut short_ihl = v4;
    short_ihl[0] = 0x44;
    for p in [&[1u8][..], &[0, 0], &[2], &[3], &[4, 1], &[0x0f, 1], &[0x20, 1]] {
        assert!(Inner::parse(p).is_err(), "{p:?}");
    }
    // The node's streams, 0x10 to 0x1f: the number and the bytes come back as written, an empty one too; a number
    // outside the range is not written.
    for (n, body) in [(htp_wire::stream::EXPORT, &b"export"[..]), (htp_wire::stream::EVIDENCE_ACK, &[][..]), (htp_wire::stream::LAST, &[7u8; 40][..])] {
        let mut b = [0u8; 64];
        let len = Inner::Stream(n, body).write(&mut b).unwrap();
        assert_eq!((len, b[0]), (1 + body.len(), n));
        assert_eq!(Inner::parse(&b[..len]), Ok(Inner::Stream(n, body)));
    }
    assert!(Inner::Stream(0x0f, &[]).write(&mut [0u8; 8]).is_err() && Inner::Stream(0x20, &[]).write(&mut [0u8; 8]).is_err());
    for ip in [&bad4[..], &v4[..27], &v6[..47], &short_ihl[..], &[0x50; 40][..]] {
        let mut b = vec![1u8];
        b.extend_from_slice(ip);
        assert!(Inner::parse(&b).is_err());
    }
}

#[test]
fn no_input_panics() {
    // A simple generator (no external crates): every length from 0 to 80, many patterns, through every parser.
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut slots: Vec<Option<Session<u8>>> = (0..4).map(|_| None).collect();
    let mut t = Table::new(&mut slots);
    t.insert(Session::new(1, 1, K1, K1, 0, 0)).unwrap();
    let mut rx = Receiver::new(K1);
    for round in 0..200_000u32 {
        let len = (round % 81) as usize;
        let mut d = vec![0u8; len];
        for b in d.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        // Make many of them look like transport records for session 1.
        if len >= 8 && round % 2 == 0 {
            d[..8].copy_from_slice(&[4, 0, 0, 0, 1, 0, 0, 0]);
        }
        let _ = Header::decode(&d);
        let _ = Inner::parse(&d);
        let _ = t.receive(i64::from(round), 3, &mut d.clone());
        let _ = rx.open(i64::from(round), &mut d);
    }
}

/// The node's streams are kept apart inside the sealed record: the stream's number is the first sealed byte, so a
/// record of one stream opens only as that stream, and changing the number (or anything else) fails the tag. The
/// header, and so the datagram, is the same for every stream: the path does not see which one it is.
#[test]
fn a_record_of_one_stream_cannot_be_made_into_another() {
    use htp_wire::stream::{EVIDENCE_FRAME, EXPORT};
    let key = [9u8; 32];
    let mut tx = Sender::new(key, 0, Policy::DEFAULT);
    let mut d = [0u8; 128];
    let n = Inner::Stream(EXPORT, b"a frame").write(&mut d[BODY..]).unwrap();
    let total = tx.seal(0, 77, &mut d, n).unwrap();
    // Opened: the export stream, and nothing else.
    let mut ok = d;
    let mut rx = Receiver::new(key);
    let len = rx.open(0, &mut ok[..total]).unwrap();
    assert_eq!(Inner::parse(&ok[BODY..BODY + len]), Ok(Inner::Stream(EXPORT, b"a frame")));
    // The sealed stream byte changed to another stream's (a stream cipher: flip the bits that differ): refused by
    // the tag, before anything is parsed, and the window has not moved.
    let mut forged = d;
    forged[BODY] ^= EXPORT ^ EVIDENCE_FRAME;
    let mut rx = Receiver::new(key);
    assert_eq!(rx.open(0, &mut forged[..total]), Err(Error::Auth));
    let mut again = d;
    assert!(rx.open(0, &mut again[..total]).is_ok(), "the true record still opens after the forged one");
    // The same bytes on two streams give datagrams of the same length and the same clear header.
    let mut tx2 = Sender::new(key, 0, Policy::DEFAULT);
    let mut e = [0u8; 128];
    let n2 = Inner::Stream(EVIDENCE_FRAME, b"a frame").write(&mut e[BODY..]).unwrap();
    let total2 = tx2.seal(0, 77, &mut e, n2).unwrap();
    assert_eq!((total, &d[..BODY]), (total2, &e[..BODY]));
}
