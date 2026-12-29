// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Renewed Shield lists (ADR 0093): who confirms a statement, which list key an owner admitted, how a file comes over
//! the stream, and what Mission Control may claim. The byte vectors stand in `docs/design/htp-v2-vectors.md`; their
//! signatures were also checked by an Ed25519 written in Python from RFC 8032.
// A list number is written as its day and counter: 2026_12_29_01.
#![allow(clippy::inconsistent_digit_grouping)]
use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};
use htp_wire::renew::*;

const NUMBER: Number = 2026_12_29_01;

fn pair(seed: u8) -> KeyPair {
    KeyPair::from_seed(Seed::new([seed; 32]))
}

fn key(seed: u8) -> [u8; 32] {
    *pair(seed).pk
}

fn sign(seed: u8, m: &[u8]) -> [u8; 64] {
    *pair(seed).sk.sign(m, None)
}

fn verify(k: &[u8; 32], m: &[u8], s: &[u8; 64]) -> bool {
    PublicKey::new(*k).verify(m, &Signature::new(*s)).is_ok()
}

fn day(d: u32) -> Day {
    Day::new(d).unwrap()
}

/// Witnesses 1, 2, 3 have the seeds 0x11, 0x12, 0x13.
fn witnesses() -> [[u8; 32]; WITNESSES] {
    [key(0x11), key(0x12), key(0x13)]
}

fn statement(signers: [Option<u8>; WITNESSES]) -> Statement {
    let mut s = Statement { number: NUMBER, day: day(20261230), block: [0xb1; 32], allow: [0xa1; 32], signatures: [None; WITNESSES] };
    s.signatures = signers.map(|w| w.map(|w| sign(w, &s.signed())));
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn only_days_that_exist_make_a_number() {
    for d in [20261229, 20280229, 20000229, 20261231] {
        assert_eq!(Day::new(d).map(Day::get), Some(d));
    }
    for d in [0, 20260229, 21000229, 20261301, 20260001, 20261200, 20261232, 20260431, 19991231, u32::MAX] {
        assert_eq!(Day::new(d), None, "{d}");
    }
    assert_eq!(Day::of(NUMBER), Some(day(20261229)));
    assert_eq!(Day::of(2026_12_29_00), None, "a counter starts at 1");
    assert_eq!(Day::of(u32::MAX), None, "the number that would lock every later list out");
    assert_eq!(day(20270101).since(day(20261229)), 3);
    assert_eq!(day(20280301).since(day(20280228)), 2);
    assert_eq!(day(20261229).since(day(20270101)), -3);
}

#[test]
fn two_different_witnesses_confirm_and_nothing_less_does() {
    let ask = |signers| confirm(&statement(signers), &witnesses(), verify);
    assert!(ask([Some(0x11), Some(0x12), Some(0x13)]).holds());
    for two in [[Some(0x11), Some(0x12), None], [Some(0x11), None, Some(0x13)], [None, Some(0x12), Some(0x13)]] {
        assert!(ask(two).holds());
    }
    for one in [[Some(0x11), None, None], [None, Some(0x12), None], [None, None, Some(0x13)]] {
        assert!(!ask(one).holds());
    }
    // One witness in the places of two, and somebody who is no witness.
    assert_eq!(ask([Some(0x11), Some(0x11), None]), Confirmation { signed: 0b001, wrong: 0b010 });
    assert_eq!(ask([Some(0x99), Some(0x99), Some(0x99)]), Confirmation { signed: 0, wrong: 0b111 });
    // One that disagrees is recorded and does not stop the two that agree.
    let dissent = ask([Some(0x11), Some(0x99), Some(0x13)]);
    assert!(dissent.holds());
    assert_eq!(dissent.wrong, 0b010);
    // The same key given for two witnesses is one witness: nothing is confirmed.
    let (a, b) = (key(0x11), key(0x12));
    for keys in [[a, a, b], [a, b, a], [b, a, a]] {
        let s = statement([Some(0x11), Some(0x11), Some(0x11)]);
        assert!(!confirm(&s, &keys, verify).holds());
    }
}

#[test]
fn a_signature_holds_for_every_field_of_its_statement() {
    let good = statement([Some(0x11), Some(0x12), None]);
    let changed: [fn(&mut Statement); 4] = [|s| s.number += 1, |s| s.day = Day::new(20261231).unwrap(), |s| s.block[31] ^= 1, |s| s.allow[0] ^= 1];
    for change in changed {
        let mut s = good;
        change(&mut s);
        assert_eq!(confirm(&s, &witnesses(), verify), Confirmation { signed: 0, wrong: 0b011 });
    }
}

#[test]
fn a_statement_file_that_is_not_exact_is_refused() {
    let s = statement([Some(0x11), None, Some(0x13)]);
    let mut b = [0u8; STATEMENT_MAX];
    let n = s.encode(&mut b).unwrap();
    assert_eq!(n, SIGNED + 2 * 65);
    assert_eq!(Statement::decode(&b[..n]), Some(s));
    const { assert!(STATEMENT_MAX < 512) };
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut d = b[..n].to_vec();
        f(&mut d);
        assert_eq!(Statement::decode(&d), None);
    };
    bad(&|d| d.truncate(SIGNED)); // nobody signed
    bad(&|d| d.truncate(n - 1));
    bad(&|d| d.push(0));
    bad(&|d| d[0] ^= 1);
    bad(&|d| d[SIGNED] = 3); // the same witness twice
    bad(&|d| d[SIGNED] = 0);
    bad(&|d| d[SIGNED + 65] = 4);
    bad(&|d| d[12..16].copy_from_slice(&20261228u32.to_le_bytes())); // signed before the list's day
    bad(&|d| d[8..12].copy_from_slice(&2026_13_01_01u32.to_le_bytes()));
    assert_eq!(statement([None; WITNESSES]).encode(&mut b), None);
    assert_eq!(s.encode(&mut b[..n - 1]), None, "too short a buffer");
}

fn record(generation: u64, k: Option<[u8; 32]>, signer: u8) -> KeyRecord {
    let mut r = KeyRecord { generation, key: k, signature: [0; 64] };
    r.signature = sign(signer, &r.signed());
    r
}

/// The owner has seed 0x21, the operator 0x22, a list key 0x31.
#[test]
fn only_the_owner_admits_a_list_key_and_only_forwards() {
    let (owner, others) = (key(0x21), [key(0x22), key(0x11)]);
    let check = |r: KeyRecord, held| KeyRecord::decode(&r.encode()).unwrap().check(held, &owner, &others, verify);
    assert_eq!(check(record(1, Some(key(0x31)), 0x21), 0), Ok(()));
    assert_eq!(check(record(1, Some(key(0x31)), 0x21), 1), Err(KeyRefused::Old), "the same record again");
    assert_eq!(check(record(4, Some(key(0x31)), 0x21), 5), Err(KeyRefused::Old));
    assert_eq!(check(record(5, None, 0x21), 4), Ok(()), "a withdrawal");
    assert_eq!(record(5, None, 0x21).encode()[16..48], [0; 32]);
    for signer in [0x22, 0x31, 0x11] {
        assert_eq!(check(record(2, Some(key(0x31)), signer), 1), Err(KeyRefused::Signature));
    }
    for reused in [0x21, 0x22, 0x11] {
        assert_eq!(check(record(2, Some(key(reused)), 0x21), 1), Err(KeyRefused::Reused));
    }
    let mut moved = record(2, Some(key(0x31)), 0x21);
    moved.key = Some(key(0x32));
    assert_eq!(check(moved, 1), Err(KeyRefused::Signature));
    moved.key = None;
    assert_eq!(check(moved, 1), Err(KeyRefused::Signature), "a record is not turned into a withdrawal");
    let mut later = record(2, Some(key(0x31)), 0x21);
    later.generation = 9;
    assert_eq!(check(later, 1), Err(KeyRefused::Signature));
    assert_eq!(KeyRecord::decode(&record(0, None, 0x21).encode()), None);
    // A witness's statement is no record of a key, and the other way round.
    let (s, r) = (statement([Some(0x11), None, None]).signed(), record(1, None, 0x21).signed());
    assert_ne!(s[..8], r[..8]);
}

/// A device fetches everything from a server that loses, repeats and swaps answers.
#[test]
fn a_file_comes_whole_through_lost_and_repeated_answers() {
    let list: Vec<u8> = (0..PART * 3 + 77).map(|i| (i * 7 % 251) as u8).collect();
    for whole in [&list[..], &list[..PART * 2], &list[..1]] {
        let mut f = Fetch::of(File::Block, NUMBER).unwrap();
        let (mut got, mut turn, mut before) = (vec![], 0, None);
        while let Some(ask) = f.ask() {
            turn += 1;
            assert!(turn < 50, "it does not end");
            let mut b = [0u8; MESSAGE_MAX];
            let n = ask.encode(&mut b).unwrap();
            let Some(Message::Ask { file, number: Some(number), from }) = Message::decode(&b[..n]) else { panic!() };
            let n = Message::part(file, number, from, whole).unwrap().encode(&mut b).unwrap();
            let answer = b[..n].to_vec();
            if turn % 3 == 0 {
                continue; // lost
            }
            if let Some(old) = before.replace(answer.clone()) {
                assert_eq!(f.take(&Message::decode(&old).unwrap()), Taken::Ignore);
            }
            let Message::Part { bytes, .. } = Message::decode(&answer).unwrap() else { panic!() };
            let Taken::Store(at) = f.take(&Message::decode(&answer).unwrap()) else { panic!() };
            assert_eq!(at, got.len()..got.len() + bytes.len());
            got.extend_from_slice(bytes);
        }
        assert!(f.done() && got == whole);
    }
}

#[test]
fn a_fetch_takes_only_its_own_file_and_starts_again_when_that_changes() {
    let list = vec![5u8; PART * 2];
    let part = |file, number, from, whole| Message::part(file, number, from, whole).unwrap();
    let mut f = Fetch::of(File::Block, NUMBER).unwrap();
    assert_eq!(f.take(&part(File::Allow, NUMBER, 0, &list)), Taken::Ignore);
    assert_eq!(f.take(&part(File::Block, NUMBER + 1, 0, &list)), Taken::Ignore);
    assert_eq!(f.take(&part(File::Block, NUMBER, PART as u32, &list)), Taken::Ignore);
    assert_eq!(f.take(&Message::Gone { file: File::Allow, number: Some(NUMBER) }), Taken::Ignore);
    assert_eq!(f, Fetch::of(File::Block, NUMBER).unwrap(), "nothing that is ignored changes the fetch");
    // An unsound answer that did not come through `decode`.
    assert_eq!(f.take(&Message::Part { file: File::Block, number: NUMBER, from: 0, total: 9, bytes: &[] }), Taken::Ignore);
    assert_eq!(f.take(&part(File::Block, NUMBER, 0, &list)), Taken::Store(0..PART));
    assert_eq!(f.take(&part(File::Block, NUMBER, PART as u32, &list[..PART + 1])), Taken::Restart, "another length");
    assert_eq!(f.take(&Message::Gone { file: File::Block, number: Some(NUMBER) }), Taken::Restart);
    assert_eq!(f.take(&part(File::Block, NUMBER, PART as u32, &list)), Taken::Store(PART..PART * 2));
    assert!(f.done() && f.ask().is_none());
    assert_eq!(f.take(&Message::Gone { file: File::Block, number: Some(NUMBER) }), Taken::Ignore, "it is already here");

    let mut f = Fetch::newest();
    assert_eq!((f.number(), f.ask()), (None, Some(Message::Ask { file: File::Statement, number: None, from: 0 })));
    assert_eq!(f.take(&part(File::Statement, NUMBER, 0, &[1; 145])), Taken::Store(0..145));
    assert_eq!((f.number(), f.done()), (Some(NUMBER), true));
    assert_eq!(Fetch::of(File::Block, 7), None);
}

#[test]
fn the_stream_refuses_what_breaks_its_rules() {
    let mut b = [0u8; MESSAGE_MAX];
    let list = vec![1u8; PART + 1];
    for m in [
        Message::Ask { file: File::Block, number: None, from: 0 }, // "newest" is only for the statement
        Message::Ask { file: File::Block, number: Some(NUMBER), from: 1 },
        Message::Ask { file: File::Block, number: Some(NUMBER), from: 16 << 20 },
        Message::Ask { file: File::Statement, number: Some(12), from: 0 },
        Message::Part { file: File::Block, number: NUMBER, from: 0, total: PART as u32 + 1, bytes: &list[..5] }, // a part that is not full
        Message::Part { file: File::Block, number: NUMBER, from: 0, total: 0, bytes: &[] },
        Message::Part { file: File::BlockSig, number: NUMBER, from: 0, total: 513, bytes: &list[..513] },
        Message::Part { file: File::Block, number: NUMBER, from: 0, total: (16 << 20) + 1, bytes: &list[..PART] },
        Message::Gone { file: File::Allow, number: None },
    ] {
        assert_eq!(m.encode(&mut b), None, "{m:?}");
    }
    assert_eq!(Message::part(File::Block, NUMBER, 2 * PART as u32, &list), None, "past the end");
    // The longest answer fits a record that crosses any IPv6 path (1,280 bytes less the IPv6 and UDP headers).
    const { assert!(MESSAGE_MAX + 1 + htp_wire::OVERHEAD <= 1280 - 48) };
}

#[test]
fn mission_control_claims_only_what_is_known() {
    let (n, newer) = (Some(NUMBER), 2027_01_05_01);
    let at = |d| Some(day(d));
    let seen = |n, d| Some((n, day(d)));
    assert_eq!(state(None, seen(NUMBER, 20261230), at(20261230), true), State::NeverRenewed);
    assert_eq!(state(n, seen(NUMBER, 20261230), at(20261230), true), State::UpToDate);
    assert_eq!(state(n, seen(NUMBER, 20261230), at(20270109), true), State::UpToDate, "ten days");
    assert_eq!(state(n, seen(NUMBER, 20261230), at(20270110), true), State::NotCheckedSince(day(20261230)), "eleven");
    assert_eq!(state(n, seen(NUMBER, 20261230), at(20261230), false), State::NotCheckedSince(day(20261230)), "turned off");
    assert_eq!(state(n, None, at(20261230), true), State::NotCheckedSince(day(20261229)), "never confirmed");
    assert_eq!(state(n, seen(newer, 20270105), at(20270105), true), State::Behind(newer));
    assert_eq!(state(n, seen(newer, 20270105), None, false), State::Behind(newer), "needs no clock");
    assert_eq!(state(n, seen(2026_12_22_01, 20261230), at(20261230), true), State::NotCheckedSince(day(20261229)), "a statement about an older list");
    assert_eq!(state(n, seen(NUMBER, 20261230), None, true), State::ListOf(day(20261229)));
    assert_eq!(state(n, seen(NUMBER, 20261230), at(20200101), true), State::ListOf(day(20261229)), "a clock that is wrong");
    assert_eq!(state(n, seen(NUMBER, 20261230), at(20261229), true), State::UpToDate, "one day is a time zone");
}

const STATEMENT: &str = "4851524e57533100952ec4786e293501b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a101deba8af629416dd9bd45d5ed5c2c71c067c4ceefdb47ccc5ee8f8927eff84278441357a5c4425c326c110134eba5e43684ba0d7f9acf0db79ace51315c72bc08036fcd84e2c131018ba2ec00be0f82676c5c8ac12e6ef56f4c58ff91c30fad8d6d5b05dc825f0c57669b9a3ac0fab0fa35505225a5215faf76c4f6cc5dae6a0b0a";
const RECORD: &str = "4851524e574b3100010000000000000048075a597e721a156e2e0799de5cc0c5324dc6e7eaf1cdd46250868ec53215dd21922589ea8907572e2da8e9b4c4b7727742ccbeb7d574029406b728ea0b92ca9cd5b31edaae8a43e6d54c360a8f1e8e2e213345fea11670785899c5a0899105";
const WITHDRAWN: &str = "4851524e574b3100020000000000000000000000000000000000000000000000000000000000000000000000000000000c340be4486d49d8432f9acac40716af4d7f17d762ad1a8138f302ab86b1193f0094073126d051d9dedf8ff8e94b48a0d24a1b2c597b86181a7b57e4d9549200";

#[test]
fn the_vectors() {
    let mut b = [0u8; MESSAGE_MAX];
    let n = statement([Some(0x11), None, Some(0x13)]).encode(&mut b).unwrap();
    assert_eq!(hex(&b[..n]), STATEMENT);
    assert_eq!(hex(&record(1, Some(key(0x31)), 0x21).encode()), RECORD);
    assert_eq!(hex(&record(2, None, 0x21).encode()), WITHDRAWN);
    for (m, want) in [
        (Message::Ask { file: File::Statement, number: None, from: 0 }, "01000000000000000000"),
        (Message::Ask { file: File::Block, number: Some(NUMBER), from: 1024 }, "0103952ec47800040000"),
        (Message::Part { file: File::Allow, number: NUMBER, from: 0, total: 3, bytes: b"a.b" }, "0204952ec4780000000003000000612e62"),
        (Message::Gone { file: File::Block, number: Some(NUMBER) }, "0303952ec478"),
        (Message::Gone { file: File::Statement, number: None }, "030000000000"),
    ] {
        let n = m.encode(&mut b).unwrap();
        assert_eq!(hex(&b[..n]), want, "{m:?}");
        assert_eq!(Message::decode(&b[..n]), Some(m));
    }
}
