// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of a session's records into the device's end of an open session (`testkit/mutate.rs`).
//!
//! The sender is anyone on the path: it sees every sealed record the node sent and holds no key. The
//! device's record layer is the kernel's `htp-noise`; the node's records here are sealed by `htp-wire` on the
//! same two keys, so the two implementations are also read against each other.
//!
//! The rule, for every datagram:
//! - **one that is not, byte for byte, a record the node sealed is refused as a record**, and takes nothing
//!   from the session;
//! - **a record the node sealed is taken once**, and what the device is handed is what the node sealed;
//!   given again it is refused as a repeat.
//!
//! So at the end every record the node sealed and the sender held back is still taken.
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

use ed25519_compact::{KeyPair, Seed};
use hsp_link::connect::{Channel, Hello};
use hsp_link::remote::{Error, Event, Remote, DATAGRAM_MAX};
use hsp_link::{kind, ACK};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{hs_chunk, responder_read_msg1, responder_write_msg2, HsReasm, ResponderRandomness, ResponderStatic};
use htp_wire::control::Message;
use htp_wire::{Header, Inner, Kind, Session, BODY, HEADER};

struct Counter(u8);
impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            self.0 = self.0.wrapping_mul(13).wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

const DEVICE: u32 = 0x1d0c_0de5;
const NODE: u32 = 0x00c0_ffee;

/// A whole handshake: the device's channel, and the node's records as `htp-wire` writes them.
fn opened() -> (Channel, Session<()>) {
    let (dev, node) = (KeyPair::from_seed(Seed::new([1; 32])), ResponderStatic::from_seeds(&[0x20; 32], &[0x21; 32], &[0x22; 32]));
    let mut hello = Hello::new(&dev, &node.public(), &mut Counter(3), DEVICE, b"").unwrap();
    let mut reasm = HsReasm::new();
    assert!(hello.datagrams(|d| {
        reasm.feed(&d[HEADER..]).unwrap();
        true
    }));
    let pending = responder_read_msg1(&node, &dev.pk, reasm.message()).unwrap();
    let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([0x71; 32], [0x72; 32]), b"").unwrap();
    let mut channel = None;
    assert!(hs_chunk(msg2.as_slice(), |fragment| {
        let mut d = vec![0u8; HEADER];
        Header { kind: Kind::Response, index: DEVICE }.encode((&mut d[..HEADER]).try_into().unwrap());
        d.extend_from_slice(&NODE.to_le_bytes());
        d.extend_from_slice(fragment);
        channel = hello.receive(0, &d, &mut []).unwrap();
        true
    }));
    (channel.expect("msg2 was whole").0, Session::new(NODE, DEVICE, session.send.key_for_test(), session.recv.key_for_test(), (), 0))
}

/// What the node sealed in one record, as the device should be handed it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Sealed {
    Quiet,
    Control(Vec<u8>),
    Ip(Vec<u8>),
    /// A storage frame: taken by the exchange layer, or refused by it; either way the record is used.
    Storage,
}

#[test]
fn only_a_record_the_node_sealed_is_taken_and_only_once() {
    let (channel, mut node) = opened();
    let mut device: Remote<Channel> = channel.storage();
    // A command under way, so that storage frames reach the exchange layer.
    let request = vec![0x33u8; 300];
    device.begin(40, request.len()).unwrap();
    let mut out = [0u8; DATAGRAM_MAX];
    while device.send(0, &request, &mut out).unwrap().is_some() {}
    let exchange = device.exchanges();

    // The node's records: every kind, several of each.
    let mut close = [0u8; 16];
    let n = Message::Close(1).encode(&mut close).unwrap();
    let mut ip = vec![0x45u8, 0, 0, 28];
    ip.extend([7u8; 24]);
    let mut ack = vec![kind::REQUEST_ACK];
    ack.extend(exchange.to_le_bytes());
    ack.extend(1u64.to_le_bytes());
    assert_eq!(ack.len(), ACK);
    let mut stray = ack.clone();
    stray[1..5].copy_from_slice(&(exchange + 9).to_le_bytes());
    let kinds: Vec<(Inner<'_>, Sealed)> = vec![
        (Inner::Keepalive, Sealed::Quiet),
        (Inner::Control(&close[..n]), Sealed::Control(close[..n].to_vec())),
        (Inner::Ip(&ip), Sealed::Ip(ip.clone())),
        (Inner::Stream(htp_wire::stream::FIRST, b"the node's own stream"), Sealed::Quiet),
        (Inner::Storage(&ack), Sealed::Storage),
        (Inner::Storage(&stray), Sealed::Storage),
    ];
    let mut records: Vec<(Vec<u8>, Sealed)> = Vec::new();
    for round in 0..8 {
        for (inner, what) in &kinds {
            let mut d = vec![0u8; DATAGRAM_MAX];
            let len = inner.write(&mut d[BODY..]).unwrap();
            let n = node.seal(round, &mut d, len).unwrap();
            d.truncate(n);
            records.push((d, what.clone()));
        }
    }
    let corpus: Vec<Vec<u8>> = records.iter().map(|r| r.0.clone()).collect();
    let mut used = vec![false; records.len()];
    let (mut answer, mut back) = (vec![0u8; 8192], [0u8; DATAGRAM_MAX]);

    // One datagram into the device, held to the rule.
    let mut give = |device: &mut Remote<Channel>, used: &mut Vec<bool>, d: &[u8]| -> bool {
        let mut buf = d.to_vec();
        let result = device.receive(1, &mut buf, &mut answer, &mut back).map(|r| match r.event {
            Event::None | Event::Answer { .. } => Sealed::Quiet,
            Event::Control(c) => Sealed::Control(c.to_vec()),
            Event::Ip(p) => Sealed::Ip(p.to_vec()),
        });
        match records.iter().position(|r| r.0 == d) {
            None => {
                assert!(matches!(result, Err(Error::Record(_))), "a datagram the node did not seal was not refused as a record: {result:?} for {d:02x?}");
                false
            }
            Some(i) if used[i] => {
                assert_eq!(result, Err(Error::Record(htp_wire::Error::Replay)), "record {i} given twice");
                false
            }
            Some(i) => {
                used[i] = true;
                match (&records[i].1, result) {
                    (Sealed::Storage, Ok(Sealed::Quiet) | Err(Error::Link(_))) => {}
                    (want, Ok(got)) if *want == got => {}
                    (want, got) => panic!("record {i}: sealed {want:?}, the device was handed {got:?}"),
                }
                true
            }
        }
    };
    let (accepted, refused) = mutate::run(0x5345_5353, &corpus, |d| give(&mut device, &mut used, d));
    assert!(accepted > 0 && refused > 0, "{accepted} accepted, {refused} refused");
    // What the sender held back is still taken: nothing it sent took anything from the session.
    for i in 0..records.len() {
        if !used[i] {
            assert!(give(&mut device, &mut used, &corpus[i]), "record {i}");
        }
    }
    // And the session goes on: a record sealed now is taken.
    let mut d = vec![0u8; DATAGRAM_MAX];
    let len = Inner::Control(&close[..n]).write(&mut d[BODY..]).unwrap();
    let n2 = node.seal(9, &mut d, len).unwrap();
    assert!(matches!(device.receive(9, &mut d[..n2], &mut answer, &mut back).map(|r| r.event), Ok(Event::Control(_))));
}
