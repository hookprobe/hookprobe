// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `hsp_client::keys`: HPKE against RFC 9180's vectors, and the roster, envelopes, epochs, recovery and
//! checkpoints as a household would meet them, with every record changed a bit at a time.
#![cfg(feature = "keys")]

use hsp_client::keys::{anchor, checkpoint, envelope, fingerprint, hpke, link, recovery_from_text, recovery_text, Entry, Error, Keys, Kind, Public, Roster, ANCHOR, CHECKPOINT, ENTRY, ENVELOPE, LINK, MEMBERS};
use hsp_client::seal::{seal_manifest, Content, Key, Opening, Place, Wrap, MANIFEST_OVERHEAD};

fn hex<const N: usize>(s: &str) -> [u8; N] {
    core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// RFC 9180, appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode.
#[test]
fn hpke_is_rfc_9180s() {
    let info = bytes("4f6465206f6e2061204772656369616e2055726e");
    let sk_e: [u8; 32] = hex("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600");
    let pk_e: [u8; 32] = hex("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
    let pk_r: [u8; 32] = hex("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
    let sk_r: [u8; 32] = hex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
    let shared: [u8; 32] = hex("0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7");

    let (enc, secret) = hpke::encap(&sk_e, &pk_r).unwrap();
    assert_eq!((enc, secret), (pk_e, shared));
    let sk_r = x25519_dalek::StaticSecret::from(sk_r);
    assert_eq!(hpke::decap(&sk_r, &enc), Some(shared));
    let (key, nonce) = hpke::schedule(&shared, &info);
    assert_eq!(key, hex::<32>("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91"));
    assert_eq!(nonce, hex::<12>("5c4d98150661b848853b547f"));

    // The first encryption of the context, which is the only one this code makes.
    let pt = bytes("4265617574792069732074727574682c20747275746820626561757479");
    let ct = bytes("1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28");
    let aad = bytes("436f756e742d30");
    let mut text = pt.clone();
    let (enc, tag) = hpke::seal(&sk_e, &pk_r, &info, &aad, &mut text).unwrap();
    assert_eq!(enc, pk_e);
    assert_eq!([text.as_slice(), tag.as_slice()].concat(), ct);
    hpke::open(&sk_r, &enc, &info, &aad, &mut text, &tag).unwrap();
    assert_eq!(text, pt);

    // A public key of small order gives an all-zero result: refused, as the RFC requires.
    assert!(hpke::encap(&sk_e, &[0; 32]).is_none());
    assert!(hpke::decap(&sk_r, &[0; 32]).is_none());
}

const NODE: [u8; 32] = [7; 32];

fn device(n: u8) -> Keys {
    Keys::device(&[n; 32])
}

/// A roster begun by device 1, with the recovery key named and device 2 added by device 1.
fn household() -> (Roster, Vec<[u8; ENTRY]>) {
    let (a, b, r) = (device(1), device(2), Keys::recovery(&[9; 32]));
    let mut roster = Roster::new(NODE, 1);
    let mut chain = vec![];
    for (kind, subject) in [(Kind::Add, a.public()), (Kind::Recovery, r.public()), (Kind::Add, b.public())] {
        let e = Entry::sign(&roster, kind, &subject, &a);
        roster.take(&e).unwrap();
        chain.push(e);
    }
    (roster, chain)
}

#[test]
fn the_roster_is_a_chain_only_members_extend() {
    let (roster, chain) = household();
    assert_eq!(roster.head().0, 3);
    assert_eq!(roster.members().count(), 3);
    assert_eq!(roster.members().filter(|m| m.1).count(), 1);

    // The same chain read by another device gives the same head; a chain for another node or namespace, none.
    let mut again = Roster::new(NODE, 1);
    for e in &chain {
        again.take(e).unwrap();
    }
    assert_eq!(again.head(), roster.head());
    assert_eq!(Roster::new([8; 32], 1).take(&chain[0]), Err(Error::Chain));
    assert_eq!(Roster::new(NODE, 2).take(&chain[0]), Err(Error::Chain));

    // Out of order, twice, or with one left out: refused.
    let mut r = Roster::new(NODE, 1);
    assert_eq!(r.take(&chain[1]), Err(Error::Chain));
    r.take(&chain[0]).unwrap();
    assert_eq!(r.take(&chain[0]), Err(Error::Chain));
    assert_eq!(r.take(&chain[2]), Err(Error::Chain));

    // Every bit of every entry counts.
    for (n, e) in chain.iter().enumerate() {
        for bit in 0..ENTRY * 8 {
            let mut r = Roster::new(NODE, 1);
            for before in &chain[..n] {
                r.take(before).unwrap();
            }
            let mut changed = *e;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(r.take(&changed).is_err(), "entry {n}, bit {bit}");
            assert_eq!(r.head().0 as usize, n);
        }
    }
    assert_eq!(Roster::new(NODE, 1).take(&chain[0][..ENTRY - 1]), Err(Error::Unknown));

    // The node, or anyone who is not a member, cannot write a link; nor can the first entry add someone else.
    let stranger = device(50);
    let mut r = roster.clone();
    assert_eq!(r.take(&Entry::sign(&r, Kind::Add, &stranger.public(), &stranger)), Err(Error::Signer));
    assert_eq!(r.take(&Entry::sign(&r, Kind::Revoke, &device(2).public(), &stranger)), Err(Error::Signer));
    let empty = Roster::new(NODE, 1);
    assert_eq!(empty.clone().take(&Entry::sign(&empty, Kind::Add, &device(2).public(), &stranger)), Err(Error::Rule));
    assert_eq!(empty.clone().take(&Entry::sign(&empty, Kind::Recovery, &stranger.public(), &stranger)), Err(Error::Rule));

    // What the chain does not allow.
    assert_eq!(r.take(&Entry::sign(&r, Kind::Add, &device(2).public(), &device(1))), Err(Error::Rule), "there already");
    assert_eq!(r.take(&Entry::sign(&r, Kind::Revoke, &stranger.public(), &device(1))), Err(Error::Rule), "not there");
    let mixed = Public { sign: stranger.public().sign, kex: device(2).public().kex };
    assert_eq!(r.take(&Entry::sign(&r, Kind::Add, &mixed, &device(1))), Err(Error::Rule), "another member's key");
    assert_eq!(r.head(), roster.head(), "a refused entry changes nothing");

    // A revoked device signs nothing more, and the last device cannot be revoked.
    r.take(&Entry::sign(&r, Kind::Revoke, &device(2).public(), &device(1))).unwrap();
    assert!(!r.member(&device(2).public().sign));
    assert_eq!(r.take(&Entry::sign(&r, Kind::Add, &stranger.public(), &device(2))), Err(Error::Signer));
    assert_eq!(r.take(&Entry::sign(&r, Kind::Revoke, &device(1).public(), &device(1))), Err(Error::Rule));

    // A new recovery key takes the old one's place.
    let newer = Keys::recovery(&[10; 32]);
    r.take(&Entry::sign(&r, Kind::Recovery, &newer.public(), &device(1))).unwrap();
    assert!(r.member(&newer.public().sign) && !r.member(&Keys::recovery(&[9; 32]).public().sign));
    assert_eq!(r.members().filter(|m| m.1).count(), 1);

    // No more members than there is room for.
    let mut n = 100;
    while r.members().count() < MEMBERS {
        r.take(&Entry::sign(&r, Kind::Add, &device(n).public(), &device(1))).unwrap();
        n += 1;
    }
    assert_eq!(r.take(&Entry::sign(&r, Kind::Add, &device(n).public(), &device(1))), Err(Error::Rule));
}

#[test]
fn a_chain_cut_short_is_seen_by_a_device_that_saw_it_longer() {
    let (mut roster, mut chain) = household();
    let e = Entry::sign(&roster, Kind::Revoke, &device(2).public(), &device(1));
    roster.take(&e).unwrap();
    chain.push(e);
    let known = roster.head();
    // The node serves the chain without the revocation: every entry is good, and it never passes the head the
    // device kept.
    let mut served = Roster::new(NODE, 1);
    let mut passed = false;
    for e in &chain[..3] {
        served.take(e).unwrap();
        passed |= served.passes(&known);
    }
    assert!(!passed && served.member(&device(2).public().sign));
    // The whole chain does, and a longer one still does at that entry.
    let more = Entry::sign(&roster, Kind::Add, &device(3).public(), &device(1));
    chain.push(more);
    let (mut served, mut passed) = (Roster::new(NODE, 1), false);
    for e in &chain {
        served.take(e).unwrap();
        passed |= served.passes(&known);
    }
    assert!(passed);
}

#[test]
fn a_namespace_key_reaches_a_member_and_no_one_else() {
    let (roster, _) = household();
    let (a, b) = (device(1), device(2));
    let key = Key::new([0x42; 32]);
    let e = envelope::seal(&roster, &a, &b.public(), 1, &key, &[0x55; 32]).unwrap();
    assert_eq!(envelope::of(&e), Some((1, b.public().kex)));
    let (epoch, got) = envelope::open(&roster, &b, &e).unwrap();
    assert_eq!(epoch, 1);
    same_key(&got, &key);

    // Not for another member, and not for the node, which holds no secret key at all.
    assert_eq!(envelope::open(&roster, &a, &e).err(), Some(Error::Open));
    assert_eq!(envelope::open(&roster, &Keys::recovery(&[9; 32]), &e).err(), Some(Error::Open));
    // The key is nowhere in the envelope.
    assert!(!e.windows(8).any(|w| w == [0x42; 8]));
    // Every bit counts.
    for bit in 0..ENVELOPE * 8 {
        let mut changed = e;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(envelope::open(&roster, &b, &changed).is_err(), "bit {bit}");
    }
    // Only to a member, only from a member.
    assert!(envelope::seal(&roster, &a, &device(50).public(), 1, &key, &[0x55; 32]).is_none());
    assert!(envelope::seal(&roster, &device(50), &b.public(), 1, &key, &[0x55; 32]).is_none());

    // The node knows every public key. An envelope it makes itself, to hand a device a key of its choosing,
    // is not a member's.
    let mut with_node = roster.clone();
    let node = device(66);
    with_node.take(&Entry::sign(&with_node, Kind::Add, &node.public(), &a)).unwrap();
    let forged = envelope::seal(&with_node, &node, &b.public(), 2, &Key::new([0x66; 32]), &[0x56; 32]).unwrap();
    assert_eq!(envelope::open(&roster, &b, &forged).err(), Some(Error::Signer));

    // An envelope from a device since revoked is refused with its key.
    let from_b = envelope::seal(&roster, &b, &a.public(), 1, &key, &[0x57; 32]).unwrap();
    envelope::open(&roster, &a, &from_b).unwrap();
    let mut later = roster.clone();
    later.take(&Entry::sign(&later, Kind::Revoke, &b.public(), &a)).unwrap();
    assert_eq!(envelope::open(&later, &a, &from_b).err(), Some(Error::Signer));
}

fn same_key(a: &Key, b: &Key) {
    // Keys do not compare and do not print: two keys are the same if one opens what the other sealed.
    let place = Place { namespace: 1, object: 1, generation: 1 };
    let object_key = Key::new([3; 32]);
    let mut stored = vec![0u8; 4 + MANIFEST_OVERHEAD];
    seal_manifest(&Wrap { namespace_key: a, epoch: 1, salt: &[4; 32] }, &object_key, &place, &Content { chunks: 0, root: hsp_client::seal::Tree::new().root() }, b"name", &mut stored).unwrap();
    assert!(Opening::new(b, &place, &mut stored).is_ok());
}

#[test]
fn a_revocation_makes_a_new_epoch_the_revoked_device_cannot_read() {
    let (mut roster, _) = household();
    let (a, b, recovery) = (device(1), device(2), Keys::recovery(&[9; 32]));
    let (key1, key2) = (Key::new([0x11; 32]), Key::new([0x22; 32]));

    // Device 1 revokes device 2, draws the key of epoch 2, wraps it to who remains and links epoch 1 to it.
    roster.take(&Entry::sign(&roster, Kind::Revoke, &b.public(), &a)).unwrap();
    let remaining: Vec<Public> = roster.members().map(|m| m.0).collect();
    assert_eq!(remaining.len(), 2);
    let envelopes: Vec<_> = remaining.iter().enumerate().map(|(i, to)| envelope::seal(&roster, &a, to, 2, &key2, &[0x60 + i as u8; 32]).unwrap()).collect();
    assert!(envelope::seal(&roster, &a, &b.public(), 2, &key2, &[0x70; 32]).is_none(), "nothing is wrapped to a revoked device");
    let l = link::seal(1, 1, &key1, &key2);

    // The recovery key opens its envelope and walks back to epoch 1.
    let mine = envelopes.iter().find(|e| envelope::of(*e).unwrap().1 == recovery.public().kex).unwrap();
    let (epoch, newest) = envelope::open(&roster, &recovery, mine).unwrap();
    assert_eq!(epoch, 2);
    same_key(&link::open(1, 1, &l, &newest).unwrap(), &key1);

    // The revoked device holds key 1 and its own secret keys: no envelope is its own, and the link does not
    // open with the key it has.
    for e in &envelopes {
        assert!(envelope::open(&roster, &b, e).is_err());
    }
    assert_eq!(link::open(1, 1, &l, &key1).err(), Some(Error::Open));
    // A link is for one namespace and one epoch, and every bit counts.
    assert_eq!(link::open(2, 1, &l, &key2).err(), Some(Error::Open));
    assert_eq!(link::open(1, 2, &l, &key2).err(), Some(Error::Open));
    for bit in 0..LINK * 8 {
        let mut changed = l;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(link::open(1, 1, &changed, &key2).is_err(), "bit {bit}");
    }
    assert!(!l.windows(8).any(|w| w == [0x11; 8]));
}

#[test]
fn the_recovery_key_alone_brings_a_new_device_in() {
    // Every device is lost. The owner has the 65 characters written down at set-up, and a new device.
    let (roster, chain) = household();
    let key = Key::new([0x33; 32]);
    let to_recovery = envelope::seal(&roster, &device(1), &Keys::recovery(&[9; 32]).public(), 1, &key, &[0x61; 32]).unwrap();

    let text = recovery_text(&[9; 32]);
    assert_eq!(text.len(), 65);
    let typed = String::from_utf8(text.to_vec()).unwrap().to_lowercase().replace('-', " ");
    let secret = recovery_from_text(typed.as_bytes()).unwrap();
    let recovery = Keys::recovery(&secret);

    // The new device reads the chain from the node, and the recovery key signs it in.
    let mut read = Roster::new(NODE, 1);
    for e in &chain {
        read.take(e).unwrap();
    }
    let new = device(4);
    read.take(&Entry::sign(&read, Kind::Add, &new.public(), &recovery)).unwrap();
    let (_, got) = envelope::open(&read, &recovery, &to_recovery).unwrap();
    same_key(&got, &key);
    let passed_on = envelope::seal(&read, &recovery, &new.public(), 1, &got, &[0x62; 32]).unwrap();
    same_key(&envelope::open(&read, &new, &passed_on).unwrap().1, &key);

    // A slip of the pen is found: any one character changed, one left out, one too many.
    for i in 0..text.len() {
        if text[i] == b'-' {
            continue;
        }
        let mut wrong = text;
        wrong[i] = if wrong[i] == b'A' { b'B' } else { b'A' };
        assert_eq!(recovery_from_text(&wrong), None, "character {i}");
    }
    assert_eq!(recovery_from_text(&text[..64]), None);
    assert_eq!(recovery_from_text(&[text.as_slice(), b"A"].concat()), None);
    assert_eq!(recovery_from_text(b"not a key 0189"), None);
    // A device's keys and the recovery key's are never the same, even from the same 32 bytes.
    assert_ne!(Keys::device(&[9; 32]).public(), Keys::recovery(&[9; 32]).public());
}

#[test]
fn a_checkpoint_says_what_a_member_saw() {
    let (roster, _) = household();
    let c = checkpoint::sign(&roster, &device(2), 1, 41);
    let read = checkpoint::read(&roster, &c).unwrap();
    assert_eq!((read.root_generation, read.epoch, read.roster, read.signer), (41, 1, 3, device(2).public().sign));
    for bit in 0..CHECKPOINT * 8 {
        let mut changed = c;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(checkpoint::read(&roster, &changed).is_err(), "bit {bit}");
    }
    // Not the node's, not another node's or namespace's, and not a revoked device's.
    assert_eq!(checkpoint::read(&roster, &checkpoint::sign(&roster, &device(50), 1, 99)).err(), Some(Error::Signer));
    assert_eq!(checkpoint::read(&Roster::new([8; 32], 1), &c).err(), Some(Error::Chain));
    let mut later = roster.clone();
    later.take(&Entry::sign(&later, Kind::Revoke, &device(2).public(), &device(1))).unwrap();
    assert_eq!(checkpoint::read(&later, &c).err(), Some(Error::Signer));
}

#[test]
fn a_fingerprint_is_of_both_keys() {
    let (a, b) = (device(1).public(), device(2).public());
    let f = fingerprint(&a);
    assert_eq!(f.len(), 19);
    assert!(f.iter().enumerate().all(|(i, c)| if i % 5 == 4 { *c == b'-' } else { c.is_ascii_uppercase() || (b'2'..=b'7').contains(c) }));
    assert_ne!(f, fingerprint(&b));
    assert_ne!(f, fingerprint(&Public { sign: a.sign, kex: b.kex }));
    assert_ne!(f, fingerprint(&Public { sign: b.sign, kex: a.kex }));
}

/// The recovery key signs where the roster stood when it was named. A roster made up around its public half
/// does not pass through that point, and nobody without the key makes a record that says otherwise.
#[test]
fn the_recovery_key_says_where_the_roster_stood() {
    let recovery = Keys::recovery(&[77; 32]);
    let mut roster = Roster::new([7; 32], 1);
    roster.take(&Entry::sign(&roster, Kind::Add, &device(1).public(), &device(1))).unwrap();
    roster.take(&Entry::sign(&roster, Kind::Recovery, &recovery.public(), &device(1))).unwrap();
    let a = anchor::sign(&roster, &recovery);
    let key = recovery.public().sign;
    let point = anchor::read(&[7; 32], 1, &key, &a).unwrap();
    assert_eq!(point, roster.head());
    assert_eq!(point.0, 2);
    // The roster grows; it still passed through the point.
    let mut later = Roster::new([7; 32], 1);
    later.take(&Entry::sign(&later, Kind::Add, &device(1).public(), &device(1))).unwrap();
    later.take(&Entry::sign(&later, Kind::Recovery, &recovery.public(), &device(1))).unwrap();
    assert!(later.passes(&point));
    later.take(&Entry::sign(&later, Kind::Add, &device(2).public(), &device(1))).unwrap();
    assert!(!later.passes(&point), "asked after each entry, as a reader does: true once, at entry 2");

    // Another household's roster that names the same recovery key never passes through it.
    let mut made_up = Roster::new([7; 32], 1);
    made_up.take(&Entry::sign(&made_up, Kind::Add, &device(9).public(), &device(9))).unwrap();
    assert!(!made_up.passes(&point));
    made_up.take(&Entry::sign(&made_up, Kind::Recovery, &recovery.public(), &device(9))).unwrap();
    assert!(made_up.member(&key) && !made_up.passes(&point));

    for bit in 0..ANCHOR * 8 {
        let mut changed = a;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert!(anchor::read(&[7; 32], 1, &key, &changed).is_err(), "bit {bit}");
    }
    // Not another node's or namespace's, not for another key, and not signed by a device for the key.
    assert_eq!(anchor::read(&[8; 32], 1, &key, &a).err(), Some(Error::Chain));
    assert_eq!(anchor::read(&[7; 32], 2, &key, &a).err(), Some(Error::Chain));
    assert_eq!(anchor::read(&[7; 32], 1, &device(1).public().sign, &a).err(), Some(Error::Signer));
    let by_device = anchor::sign(&made_up, &device(9));
    assert_eq!(anchor::read(&[7; 32], 1, &key, &by_device).err(), Some(Error::Signer));
    assert_eq!(anchor::read(&[7; 32], 1, &key, &a[..ANCHOR - 1]).err(), Some(Error::Unknown));
    // An empty roster names no recovery key.
    assert_eq!(anchor::read(&[7; 32], 1, &key, &anchor::sign(&Roster::new([7; 32], 1), &recovery)).err(), Some(Error::Signer));
}

/// The roster's entries and the recovery record byte for byte (`docs/storage/hsp-vectors.md` section 4). The
/// bytes come from `hsp-vectors.py`, which uses none of this code or its libraries: Ed25519 and X25519 are
/// written there from RFC 8032 and RFC 7748.
#[test]
fn a_roster_and_its_recovery_record_are_stored_as_the_vectors_say() {
    let (first, recovery) = (device(1), Keys::recovery(&[77; 32]));
    assert_eq!(first.public().sign, hex::<32>("03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7"));
    assert_eq!(first.public().kex, hex::<32>("ab775ed36919de4f3f387b81f3b23d47afbbc298e7b704afd2b400fce67e330e"));
    assert_eq!(recovery.public().sign, hex::<32>("d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a2"));
    assert_eq!(recovery.public().kex, hex::<32>("8964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b"));
    let mut roster = Roster::new([7; 32], 1);
    let e0 = Entry::sign(&roster, Kind::Add, &first.public(), &first);
    assert_eq!(e0, hex::<ENTRY>("4850535201010001000000000707070707070707070707070707070707070707070707070707070707070707000000000000000000000000000000000000000000000000000000000000000003a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7ab775ed36919de4f3f387b81f3b23d47afbbc298e7b704afd2b400fce67e330e03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a78edf76c0c40b62107e8af83fc190b98470b99c03b50d90bab74fc0ee97bedeb87bfbe114aea631859b6bb44267c695faded5e9d1fd27785b4baa26fce47d2903"));
    roster.take(&e0).unwrap();
    let e1 = Entry::sign(&roster, Kind::Recovery, &recovery.public(), &first);
    assert_eq!(e1, hex::<ENTRY>("48505352010102010000000107070707070707070707070707070707070707070707070707070707070707071a89c40eb27456697646d98341557e843c8d7fbf524ce8f1a02aba65c04fa320d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a28964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7bb1682185d15c0db9190509434c63507edf49129b5cca283ab902693d787a0ef63503ea27b7001e359ab6f692b87f3fbfbf63922779d5b9cc18640704d197d0e"));
    roster.take(&e1).unwrap();
    assert_eq!(roster.head(), (2, hex::<32>("9f7ee95105aca7457be1fbe08f198b4b4319043063669620d80492bf10b20a82")));
    let written = hex::<ANCHOR>("48505341010101000707070707070707070707070707070707070707070707070707070707070707000000029f7ee95105aca7457be1fbe08f198b4b4319043063669620d80492bf10b20a82d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a22395536cb8e0e36379e0ebce89308b7e4ac2680ff05793e2c025b3cf0aa0a470d85c6f3fd5b512c7202f2b9d3c98ea4a22ec59c6da306fff858ad0dfc51cea08");
    assert_eq!(anchor::sign(&roster, &recovery), written);
    // And bytes this code did not write are read: the entries build the roster, the record names its head.
    let mut read = Roster::new([7; 32], 1);
    read.take(&hex::<ENTRY>("4850535201010001000000000707070707070707070707070707070707070707070707070707070707070707000000000000000000000000000000000000000000000000000000000000000003a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7ab775ed36919de4f3f387b81f3b23d47afbbc298e7b704afd2b400fce67e330e03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a78edf76c0c40b62107e8af83fc190b98470b99c03b50d90bab74fc0ee97bedeb87bfbe114aea631859b6bb44267c695faded5e9d1fd27785b4baa26fce47d2903")).unwrap();
    read.take(&hex::<ENTRY>("48505352010102010000000107070707070707070707070707070707070707070707070707070707070707071a89c40eb27456697646d98341557e843c8d7fbf524ce8f1a02aba65c04fa320d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a28964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7bb1682185d15c0db9190509434c63507edf49129b5cca283ab902693d787a0ef63503ea27b7001e359ab6f692b87f3fbfbf63922779d5b9cc18640704d197d0e")).unwrap();
    assert_eq!(anchor::read(&[7; 32], 1, &recovery.public().sign, &written), Ok(read.head()));
}

/// A checkpoint, a binding and an epoch link byte for byte (`docs/storage/hsp-vectors.md` section 4), from the
/// same script.
#[test]
fn a_checkpoint_a_binding_and_a_link_are_stored_as_the_vectors_say() {
    let (first, recovery) = (device(1), Keys::recovery(&[77; 32]));
    let mut roster = Roster::new([7; 32], 1);
    roster.take(&Entry::sign(&roster, Kind::Add, &first.public(), &first)).unwrap();
    roster.take(&Entry::sign(&roster, Kind::Recovery, &recovery.public(), &first)).unwrap();
    let c = hex::<CHECKPOINT>("485053430101010000000003000000020707070707070707070707070707070707070707070707070707070707070707000000000000002903a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7ccfbeab50db4c41fa2109e691cb98a66090679c130763a8596bc66fade856c11ea0ad3ccdd55e01d36dc2ec640d4ab7700c27744f4c56ec5f5cd0014cd77bd04");
    assert_eq!(checkpoint::sign(&roster, &first, 3, 41), c);
    let seen = checkpoint::read(&roster, &c).unwrap();
    assert_eq!((seen.epoch, seen.roster, seen.root_generation, seen.signer), (3, 2, 41, first.public().sign));
    let b = hex::<{ hsp_client::keys::BINDING }>("48505342010101000707070707070707070707070707070707070707070707070707070707070707000000000000000503a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7ca2a08a4ad4b908e7dff8ae4d11e4b8e2a6503c1b2af360c2e65c343155967f46a53f28c89d3355ba770aad07679f197aee0544a76ada02beaccc938d1d41701");
    assert_eq!(hsp_client::keys::binding::sign(&[7; 32], 1, &first, 5), b);
    assert_eq!(hsp_client::keys::binding::read(&[7; 32], 1, &b), Ok((first.public().sign, 5)));
    let (older, newer) = (Key::new(core::array::from_fn(|i| 0x10 + i as u8)), Key::new(core::array::from_fn(|i| 0x50 + i as u8)));
    let l = hex::<LINK>("4850534c0101010000000003565955b8ad7b221a4d8bd9d4798ae75821fc3cfc07a363efda976aaad6360dc375c7c81436b8f6062265c7bd80898e3e");
    assert_eq!(link::seal(1, 3, &older, &newer), l);
    // The key the link gives seals the same link again: it is the older key.
    let opened = link::open(1, 3, &l, &newer).ok().unwrap();
    assert_eq!(link::seal(1, 3, &opened, &newer), l);
}

/// An envelope byte for byte (`docs/storage/hsp-vectors.md` section 4): the namespace key of epoch 3 from the
/// first device to the recovery key. The script's HPKE is written from RFC 9180 and passes its appendix A.2.1.
#[test]
fn an_envelope_is_stored_as_the_vectors_say() {
    let (first, recovery) = (device(1), Keys::recovery(&[77; 32]));
    let mut roster = Roster::new([7; 32], 1);
    roster.take(&Entry::sign(&roster, Kind::Add, &first.public(), &first)).unwrap();
    roster.take(&Entry::sign(&roster, Kind::Recovery, &recovery.public(), &first)).unwrap();
    let written = hex::<ENVELOPE>("485053450101010000000003000000028964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7dccf9fc001b345c77474e76e1021bde04f7ea0ed8ee61f7f6f1a4e47a5af2f546fe6c9a6292535bf5b0d1c07ff29566cdb33d6585cd399d3aa8e554d7b3eb0ef8c203c3b57b6fa129027d6339bf5098ce4c7042b4732a6e03357081cda4392e66f18ffc4f49f3b741144efa17dba7493f1b428350d211dd72f66d93ef1910bb577fbe1b00537d6d7eb7839a64f653409");
    let key = Key::new([0x42; 32]);
    assert_eq!(envelope::seal(&roster, &first, &recovery.public(), 3, &key, &[0x56; 32]), Some(written));
    // The recovery key opens bytes this code did not write, to the same key: it wraps to the same link.
    let (epoch, opened) = envelope::open(&roster, &recovery, &written).ok().unwrap();
    assert_eq!(epoch, 3);
    let newer = Key::new([9; 32]);
    assert_eq!(link::seal(1, 3, &opened, &newer), link::seal(1, 3, &key, &newer));
}

/// An enrolment sent again is refused wherever it is put: after the device was revoked, at the end of the
/// chain it came from, in the same chain begun anew, and in another node's or namespace's roster.
#[test]
fn an_enrolment_replayed_is_refused() {
    let (a, b, r) = (device(1), device(2), Keys::recovery(&[9; 32]));
    let mut roster = Roster::new(NODE, 1);
    let first = Entry::sign(&roster, Kind::Add, &a.public(), &a);
    roster.take(&first).unwrap();
    roster.take(&Entry::sign(&roster, Kind::Recovery, &r.public(), &a)).unwrap();
    let enrolment = Entry::sign(&roster, Kind::Add, &b.public(), &a);
    roster.take(&enrolment).unwrap();
    assert!(roster.member(&b.public().sign));
    // Sent again while the device is a member: it is not entry 3.
    assert_eq!(roster.take(&enrolment), Err(Error::Chain));
    roster.take(&Entry::sign(&roster, Kind::Revoke, &b.public(), &a)).unwrap();
    assert!(!roster.member(&b.public().sign));
    // Sent again after the revocation, and the first device's own enrolment with it.
    assert_eq!(roster.take(&enrolment), Err(Error::Chain));
    assert_eq!(roster.take(&first), Err(Error::Chain));
    assert!(!roster.member(&b.public().sign));
    // A chain begun anew with the same first entry does not take it as entry 1 (the recovery entry stood there).
    let mut anew = Roster::new(NODE, 1);
    anew.take(&first).unwrap();
    assert_eq!(anew.take(&enrolment), Err(Error::Chain));
    // Another node's roster, and another namespace's, take neither.
    for mut other in [Roster::new([8; 32], 1), Roster::new(NODE, 2)] {
        assert_eq!(other.take(&first), Err(Error::Chain));
        assert_eq!(other.take(&enrolment), Err(Error::Chain));
        assert_eq!(other.head().0, 0);
    }
    // Enrolled again properly, by a new entry at the end: that is the only way back in.
    roster.take(&Entry::sign(&roster, Kind::Add, &b.public(), &a)).unwrap();
    assert!(roster.member(&b.public().sign));
}

/// Secret bytes are gone from a key's memory once it is dropped: a namespace or object key, and a member's
/// two secret keys. The memory is looked at in place, in a slot the test still owns.
#[test]
fn secret_keys_are_wiped_when_dropped() {
    use core::mem::{size_of, ManuallyDrop};
    fn holds(memory: &[u8], secret: &[u8]) -> bool {
        memory.windows(secret.len()).any(|w| w == secret)
    }
    let secret: [u8; 32] = core::array::from_fn(|i| 0xa0 ^ (i as u8).wrapping_mul(13));
    let mut key = ManuallyDrop::new(Key::new(secret));
    let at = (&*key as *const Key).cast::<u8>();
    // SAFETY: `key`'s slot is owned by this function until it returns, dropped or not, and is `size_of::<Key>()` bytes.
    let memory = |at: *const u8, len: usize| unsafe { core::slice::from_raw_parts(at, len) }.to_vec();
    assert!(holds(&memory(at, size_of::<Key>()), &secret), "the test sees the key while it lives");
    // SAFETY: dropped once, and not used as a `Key` again.
    unsafe { ManuallyDrop::drop(&mut key) };
    assert!(!holds(&memory(at, size_of::<Key>()), &secret));
    assert!(memory(at, size_of::<Key>()).iter().all(|b| *b == 0));

    // A member's keys: the Ed25519 seed and the X25519 secret, both derived from the device's 32 bytes.
    // What they are is taken from the vectors' script (`hsp-vectors.py`, `member`), not from this code.
    let mut keys = ManuallyDrop::new(Keys::device(&[1; 32]));
    let public = keys.public();
    let at = (&*keys as *const Keys).cast::<u8>();
    let before = memory(at, size_of::<Keys>());
    let seed = hex::<32>("cf2f878ee6a2405e94b0ed622597634328a7780420d5e2f812721d8902aeb3dd");
    let kex = hex::<32>("68a06bda595c8f778f9dfa077c22994508c127cd0b7b720a42b9b9a0f454bf5d");
    assert!(holds(&before, &seed) && holds(&before, &kex), "the test sees both secrets while they live");
    // SAFETY: as above.
    unsafe { ManuallyDrop::drop(&mut keys) };
    let after = memory(at, size_of::<Keys>());
    assert!(!holds(&after, &seed) && !holds(&after, &kex));
    // No half of either is left.
    assert!(!holds(&after, &seed[..16]) && !holds(&after, &seed[16..]) && !holds(&after, &kex[..16]) && !holds(&after, &kex[16..]));
    let _ = public;
}
