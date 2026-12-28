// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of the node's handshake answer into a device that is opening a session
//! (`testkit/mutate.rs`). This is the device's parser that anyone on the path reaches before anything is
//! authenticated: the sender here holds no key at all.
//!
//! Each trial is a new handshake against the responder of the kernel's `htp-noise`. The device is given a
//! few damaged datagrams (changed fragments of the true answer, cookie replies, pieces of other handshakes'
//! answers), and then:
//! - **A session opens only on the node's own answer.** If one opens, it has the node's transcript hash, and
//!   every datagram of the true answer was among what the device was given.
//! - **A datagram that is dropped leaves the handshake standing.** If no damaged datagram ended the
//!   handshake, then after `again` the true answer opens the session, with the node's transcript hash.
//! - **A failed handshake is over**: nothing after it opens a session.
//! - **A cookie reply never makes the device send more often** than once in `COOKIE_RETRY_MS`.
//!
//! A handshake costs a key exchange, so there is one trial for every 20 rounds of `HEQK_MUTATE_ROUNDS`.
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

use ed25519_compact::{KeyPair, Seed};
use hsp_link::connect::{Error, Hello, COOKIE_RETRY_MS};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{hs_chunk, htp_hs, responder_read_msg1, responder_write_msg2, HsReasm, ResponderRandomness, ResponderStatic};
use htp_wire::{Header, Kind, HEADER};

struct Counter(u64);
impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

const DEVICE: u32 = 0x1d0c_0de5;
const NODE: u32 = 0x00c0_ffee;

/// The node's answer to a hello, as type 2 datagrams, and its transcript hash.
fn respond(node: &ResponderStatic, enrolled: &KeyPair, hello: &Hello, seed: u8) -> (Vec<Vec<u8>>, [u8; 32]) {
    let mut reasm = HsReasm::new();
    let mut whole = None;
    assert!(hello.datagrams(|d| {
        whole = reasm.feed(&d[HEADER..]).unwrap();
        true
    }));
    whole.expect("msg1 is whole");
    let pending = responder_read_msg1(node, &enrolled.pk, reasm.message()).unwrap();
    let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([seed; 32], [seed ^ 0x5a; 32]), b"hello").unwrap();
    let mut out = Vec::new();
    assert!(hs_chunk(msg2.as_slice(), |fragment| {
        let mut d = vec![0u8; HEADER];
        Header { kind: Kind::Response, index: DEVICE }.encode((&mut d[..HEADER]).try_into().unwrap());
        d.extend_from_slice(&NODE.to_le_bytes());
        d.extend_from_slice(fragment);
        out.push(d);
        true
    }));
    (out, session.handshake_hash)
}

#[test]
fn a_session_opens_only_on_the_nodes_own_answer() {
    let (dev, node) = (KeyPair::from_seed(Seed::new([1; 32])), ResponderStatic::from_seeds(&[0x20; 32], &[0x21; 32], &[0x22; 32]));
    let mut rng = mutate::Rng::new(0x4f50_454e);
    // Answers to other handshakes, and cookie replies: what else a sender on the path can lay hands on.
    let mut others: Vec<Vec<u8>> = Vec::new();
    for seed in 0..2u8 {
        let hello = Hello::new(&dev, &node.public(), &mut Counter(900 + u64::from(seed)), DEVICE, b"").unwrap();
        others.extend(respond(&node, &dev, &hello, 0x30 + seed).0);
    }
    others.push(htp_hs::cookie_reply(DEVICE, &[0xc7; htp_hs::COOKIE_LEN]).to_vec());
    others.push(htp_hs::cookie_reply(DEVICE ^ 1, &[0xc8; htp_hs::COOKIE_LEN]).to_vec());

    let trials = (mutate::rounds() / 20).max(50);
    let (mut opened_late, mut ended, mut dropped, mut held) = (0usize, 0usize, 0usize, 0usize);
    for trial in 0..trials {
        let mut hello = Hello::new(&dev, &node.public(), &mut Counter(trial as u64), DEVICE, b"").unwrap();
        let (answer, hash) = respond(&node, &dev, &hello, trial as u8);
        let mut corpus = answer.clone();
        corpus.extend(others.iter().cloned());
        let mut given: Vec<Vec<u8>> = Vec::new();
        let (mut over, mut open, mut now) = (false, false, 0i64);
        let mut sent_at: Option<i64> = None;
        let mut payload = [0u8; 16];
        for _ in 0..1 + rng.below(8) {
            // One datagram in four is a true one, so that damaged ones arrive between the fragments.
            let d = if rng.below(4) == 0 { answer[rng.below(answer.len())].clone() } else { mutate::mutant(&mut rng, &corpus) };
            now += rng.below(700) as i64;
            given.push(d.clone());
            match hello.receive(now, &d, &mut payload) {
                Ok(Some((channel, n))) => {
                    assert!(!over, "a session opened after the handshake had failed");
                    assert_eq!((channel.binding(), &payload[..n]), (&hash, &b"hello"[..]), "trial {trial}: a session that is not the node's");
                    assert!(answer.iter().all(|a| given.contains(a)), "trial {trial}: a session opened without the whole answer");
                    (open, over) = (true, true);
                }
                Ok(None) => held += 1,
                Err(Error::NotOurs) => dropped += 1,
                Err(Error::Handshake(_)) => {
                    assert!(!over);
                    over = true;
                    ended += 1;
                }
                Err(Error::Over) => assert!(over, "trial {trial}: over, with nothing having ended it"),
                Err(e) => panic!("trial {trial}: {e:?}"),
            }
            // A cookie reply asks for msg1 again: never more often than once in the retry time.
            if hello.resend(now, |_| true) {
                assert!(sent_at.is_none_or(|last| now - last >= COOKIE_RETRY_MS), "trial {trial}: msg1 again after {} ms", now - sent_at.unwrap_or(0));
                sent_at = Some(now);
            }
        }
        if over {
            // Open or failed: nothing more opens anything.
            for d in &answer {
                assert_eq!(hello.receive(now, d, &mut payload).err(), Some(Error::Over));
            }
        } else {
            // Nothing ended it: the true answer still opens the session.
            hello.again();
            let mut channel = None;
            for d in &answer {
                channel = hello.receive(now, d, &mut payload).unwrap_or_else(|e| panic!("trial {trial}: the true answer after dropped datagrams: {e:?}"));
            }
            let (channel, n) = channel.unwrap_or_else(|| panic!("trial {trial}: the true answer opened nothing"));
            assert_eq!((channel.binding(), &payload[..n]), (&hash, &b"hello"[..]));
            opened_late += 1;
        }
        let _ = open;
    }
    println!("{trials} handshakes: {opened_late} opened on the true answer after damaged datagrams, {ended} ended by a changed answer; {dropped} datagrams dropped, {held} held");
    assert!(opened_late > 0 && ended > 0 && dropped > 0 && held > 0);
}
