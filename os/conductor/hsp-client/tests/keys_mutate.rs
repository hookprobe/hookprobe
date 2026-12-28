// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of the key records through the code a device reads them with (`testkit/mutate.rs`).
//!
//! The sender is the node. It stores every one of these records, knows every public key, and holds no secret
//! key. So the one rule, for every kind of record:
//!
//! **What a device accepts is, byte for byte, a record that a holder of a secret key made for that place.**
//! Nothing the node can make from the records it holds is accepted in their stead, a refusal leaves the
//! roster as it was, and nothing panics.
//!
//! Not a coverage-guided fuzzer: see the mutator's own note.
#![cfg(feature = "keys")]
#[path = "../../testkit/mutate.rs"]
mod mutate;

use hsp_client::keys::{anchor, binding, checkpoint, envelope, link, recovery_from_text, recovery_text, Entry, Keys, Kind, Roster, ENTRY};
use hsp_client::seal::Key;

const NODE: [u8; 32] = [7; 32];

fn device(n: u8) -> Keys {
    Keys::device(&[n; 32])
}

fn recovery() -> Keys {
    Keys::recovery(&[9; 32])
}

/// A roster begun by device 1, with the recovery key named and device 2 added: the roster after each entry
/// (the first is empty), and the entries.
fn household() -> (Vec<Roster>, Vec<[u8; ENTRY]>) {
    let (a, b, r) = (device(1), device(2), recovery());
    let mut roster = Roster::new(NODE, 1);
    let (mut states, mut chain) = (vec![roster.clone()], vec![]);
    for (kind, subject) in [(Kind::Add, a.public()), (Kind::Recovery, r.public()), (Kind::Add, b.public())] {
        let e = Entry::sign(&roster, kind, &subject, &a);
        roster.take(&e).unwrap();
        states.push(roster.clone());
        chain.push(e);
    }
    (states, chain)
}

fn same(a: &Roster, b: &Roster) -> bool {
    a.head() == b.head() && a.members().map(|m| (m.0.sign, m.0.kex, m.1)).eq(b.members().map(|m| (m.0.sign, m.0.kex, m.1)))
}

#[test]
fn a_roster_takes_only_the_entry_a_member_signed_for_that_place() {
    let (states, chain) = household();
    let full = &states[3];
    // What members signed for the place after the third entry, and what an outsider and the node could sign.
    let next = [
        Entry::sign(full, Kind::Add, &device(3).public(), &device(1)),
        Entry::sign(full, Kind::Revoke, &device(2).public(), &device(1)),
        Entry::sign(full, Kind::Add, &device(4).public(), &device(2)),
    ];
    let outsider = [Entry::sign(full, Kind::Add, &device(66).public(), &device(66)), Entry::sign(&states[0], Kind::Add, &device(66).public(), &device(66))];
    let mut corpus: Vec<Vec<u8>> = chain.iter().chain(&next).chain(&outsider).map(|e| e.to_vec()).collect();
    corpus.push(Entry::sign(&Roster::new([8; 32], 1), Kind::Add, &device(1).public(), &device(1)).to_vec());
    corpus.push(Entry::sign(&Roster::new(NODE, 2), Kind::Add, &device(1).public(), &device(1)).to_vec());
    for (place, state) in states.iter().enumerate() {
        // An empty roster is begun by whoever signs its first entry: there the outsider's own beginning is a
        // beginning too, and it is the device's remembered head that tells them apart (`Roster::passes`).
        let rightful: Vec<&[u8]> = match place {
            0 => vec![&chain[0], &outsider[1]],
            1 | 2 => vec![&chain[place]],
            _ => next.iter().map(|e| &e[..]).collect(),
        };
        let (accepted, refused) = mutate::run(0x4b45_5901 + place as u64, &corpus, |d| {
            let mut r = state.clone();
            match r.take(d) {
                Ok(()) => {
                    assert!(rightful.contains(&d), "place {place}: took an entry no member signed for it: {d:02x?}");
                    true
                }
                Err(_) => {
                    assert!(same(&r, state), "place {place}: a refused entry changed the roster");
                    false
                }
            }
        });
        assert!(accepted > 0 && refused > 0, "place {place}: {accepted} accepted, {refused} refused");
    }
}

#[test]
fn an_envelope_opens_only_as_the_member_sealed_it() {
    let (states, _) = household();
    let roster = &states[3];
    let (a, b) = (device(1), device(2));
    let key = Key::new([0x42; 32]);
    let to_b = envelope::seal(roster, &a, &b.public(), 1, &key, &[0x55; 32]).unwrap();
    let to_b_later = envelope::seal(roster, &a, &b.public(), 2, &Key::new([0x43; 32]), &[0x58; 32]).unwrap();
    // The node's own, sealed to the device with a key of its choosing, from a roster where it made itself a
    // member; and the other envelopes it holds.
    let mut with_node = roster.clone();
    with_node.take(&Entry::sign(&with_node, Kind::Add, &device(66).public(), &a)).unwrap();
    let corpus: Vec<Vec<u8>> = vec![
        to_b.to_vec(),
        to_b_later.to_vec(),
        envelope::seal(roster, &b, &a.public(), 1, &key, &[0x57; 32]).unwrap().to_vec(),
        envelope::seal(roster, &a, &recovery().public(), 1, &key, &[0x59; 32]).unwrap().to_vec(),
        envelope::seal(&with_node, &device(66), &b.public(), 2, &Key::new([0x66; 32]), &[0x56; 32]).unwrap().to_vec(),
    ];
    let (accepted, refused) = mutate::run(0x4b45_5902, &corpus, |d| match envelope::open(roster, &b, d) {
        Ok((epoch, _)) => {
            assert!((epoch == 1 && d == to_b) || (epoch == 2 && d == to_b_later), "opened an envelope no member sealed to this device: {d:02x?}");
            true
        }
        Err(_) => false,
    });
    assert!(accepted > 0 && refused > 0, "{accepted} accepted, {refused} refused");
}

#[test]
fn a_checkpoint_a_binding_a_recovery_record_and_a_link_are_read_only_as_signed() {
    let (states, _) = household();
    let roster = &states[3];
    // Checkpoints: members', one of them from when the roster was shorter (it says its own length, and its
    // signer is a member still); and those of a device that is not a member, of another node, and of
    // another namespace.
    let honest = [checkpoint::sign(roster, &device(2), 1, 41), checkpoint::sign(roster, &device(1), 1, 40), checkpoint::sign(roster, &recovery(), 2, 7), checkpoint::sign(&states[2], &device(1), 1, 39)];
    let mut corpus: Vec<Vec<u8>> = honest.iter().map(|c| c.to_vec()).collect();
    corpus.push(checkpoint::sign(roster, &device(66), 1, 99).to_vec());
    corpus.push(checkpoint::sign(&Roster::new([8; 32], 1), &device(1), 1, 38).to_vec());
    corpus.push(checkpoint::sign(&Roster::new(NODE, 2), &device(1), 1, 37).to_vec());
    let (accepted, refused) = mutate::run(0x4b45_5903, &corpus, |d| match checkpoint::read(roster, d) {
        Ok(_) => {
            assert!(honest.iter().any(|c| c == d), "read a checkpoint no member signed for this roster: {d:02x?}");
            true
        }
        Err(_) => false,
    });
    assert!(accepted > 0 && refused > 0, "checkpoints: {accepted} accepted, {refused} refused");

    // Bindings say who signed them; the reader's caller decides whether that is a member. So what is read
    // names the key that signed it, with the number it signed.
    let signed = [(device(1), 5u64), (device(2), 6), (device(66), u64::MAX)];
    let bindings: Vec<Vec<u8>> = signed.iter().map(|(k, n)| binding::sign(&NODE, 1, k, *n).to_vec()).collect();
    let mut corpus = bindings.clone();
    corpus.push(binding::sign(&[8; 32], 1, &device(1), 5).to_vec());
    corpus.push(binding::sign(&NODE, 2, &device(1), 5).to_vec());
    let (accepted, refused) = mutate::run(0x4b45_5904, &corpus, |d| match binding::read(&NODE, 1, d) {
        Ok((signer, number)) => {
            let at = bindings.iter().position(|b| b == d).unwrap_or_else(|| panic!("read a binding nobody signed for this node and namespace: {d:02x?}"));
            assert_eq!((signer, number), (signed[at].0.public().sign, signed[at].1));
            true
        }
        Err(_) => false,
    });
    assert!(accepted > 0 && refused > 0, "bindings: {accepted} accepted, {refused} refused");

    // The recovery record: only the recovery key's, for this node and namespace.
    let key = recovery().public().sign;
    let honest = [anchor::sign(&states[2], &recovery()), anchor::sign(roster, &recovery())];
    let mut corpus: Vec<Vec<u8>> = honest.iter().map(|c| c.to_vec()).collect();
    corpus.push(anchor::sign(roster, &device(1)).to_vec());
    corpus.push(anchor::sign(roster, &Keys::recovery(&[10; 32])).to_vec());
    let (accepted, refused) = mutate::run(0x4b45_5905, &corpus, |d| match anchor::read(&NODE, 1, &key, d) {
        Ok(point) => {
            let at = honest.iter().position(|c| c == d).unwrap_or_else(|| panic!("read a recovery record the recovery key did not sign: {d:02x?}"));
            assert_eq!(point, states[2 + at].head());
            true
        }
        Err(_) => false,
    });
    assert!(accepted > 0 && refused > 0, "recovery records: {accepted} accepted, {refused} refused");

    // A link from epoch 2 back to epoch 1: opens only as sealed, for its own namespace and epoch.
    let (older, newer) = (Key::new([0x31; 32]), Key::new([0x32; 32]));
    let honest = link::seal(1, 2, &older, &newer);
    let corpus = vec![honest.to_vec(), link::seal(2, 2, &older, &newer).to_vec(), link::seal(1, 3, &older, &newer).to_vec(), link::seal(1, 2, &older, &Key::new([0x33; 32])).to_vec()];
    let (accepted, refused) = mutate::run(0x4b45_5906, &corpus, |d| match link::open(1, 2, d, &newer) {
        Ok(_) => {
            assert!(d == honest, "opened a link that was not sealed for this namespace, epoch and key: {d:02x?}");
            true
        }
        Err(_) => false,
    });
    assert!(accepted > 0 && refused > 0, "links: {accepted} accepted, {refused} refused");
}

#[test]
fn the_recovery_text_has_one_spelling_per_key() {
    // This one is typed by a person, not sent by the node: a slip must be refused, not read as another key.
    let secrets = [[0u8; 32], [0xff; 32], [9; 32], core::array::from_fn(|i| i as u8 * 7 + 1)];
    let corpus: Vec<Vec<u8>> = secrets.iter().map(|s| recovery_text(s).to_vec()).collect();
    let (accepted, refused) = mutate::run(0x4b45_5907, &corpus, |d| match recovery_from_text(d) {
        Some(secret) => {
            assert!(secrets.contains(&secret), "a changed text was read as another key: {:?}", String::from_utf8_lossy(d));
            true
        }
        None => false,
    });
    assert!(accepted > 0 && refused > 0, "{accepted} accepted, {refused} refused");
}
