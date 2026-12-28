// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// A customer's chain of identity changes as a tampered database could return it (ADR 0092 D9). The chain holds one
// invited admin. Whatever comes next must be refused, unless the owner key signed exactly it, and must not panic. A
// change that can be read has one form only.
use heqk_idlog::*;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const T: [u8; 16] = [7; 16];
const SITE: Site = Site { origin: "https://example.org", rp_id_hash: &[1; 32] };

static START: LazyLock<Log<4, 4>> = LazyLock::new(|| {
    let owner = ed25519_compact::KeyPair::from_seed([1; 32].into());
    let c = Change { tenant: T, number: 1, previous: [0; 32], time: 1, author: OWNER, op: Op::Invite { role: Role::Admin, key: *owner.pk, until: 9 } };
    let (mut raw, mut rec) = ([0; MAX_CHANGE], [0; MAX_RECORD]);
    let n = encode(&c, &mut raw).unwrap();
    let m = record(&raw[..n], &Proof::Owner(*owner.sk.sign(&raw[..n], None)), &mut rec).unwrap();
    let mut log = Log::new(T, *owner.pk);
    log.announce(&raw[..n]);
    log.apply(&rec[..m], &SITE).unwrap();
    log
});

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else { return };
    if let Some(c) = decode(rest) {
        let mut b = [0; MAX_CHANGE];
        let n = encode(&c, &mut b).unwrap();
        assert!(&b[..n] == rest);
    }
    let mut log = START.clone();
    // Half of the time the record gets a genuine place in the chain, so that the rules behind it are reached.
    let mut rec = rest.to_vec();
    if pick & 1 == 1 && rec.len() > 2 + 64 {
        rec[2..10].copy_from_slice(b"HQIDCHG1");
        rec[10..26].copy_from_slice(&T);
        rec[26..34].copy_from_slice(&2u64.to_be_bytes());
        rec[34..66].copy_from_slice(&log.head().digest);
    }
    if rec.len() > 2 {
        let n = usize::from(u16::from_be_bytes([rec[0], rec[1]]));
        if let Some(raw) = rec.get(2..2 + n) {
            log.announce(raw);
        }
    }
    let before = log.head();
    assert!(log.apply(&rec, &SITE).is_err());
    assert!(log.head() == before && log.users().count() == 1);
});
