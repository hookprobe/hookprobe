// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
// Both ends of the identity store's protocol (ADR 0092 D9): heqk reads what a taken-over connector answers, and the
// connector reads what comes in. Whatever can be read has one form only. Nothing that was not sealed opens.
use heqk_idstore::*;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut b = vec![0; MAX_REPLY.max(data.len())];
    if let Some(q) = Request::decode(data) {
        let n = q.encode(&mut b).unwrap();
        assert!(&b[..n] == data);
    }
    if let Some(r) = Reply::decode(data) {
        let n = r.encode(&mut b).unwrap();
        assert!(&b[..n] == data);
        if let Reply::Page(page) = r {
            let bytes: usize = page.map(|e| named(e).map_or(e.len(), |(_, name)| 8 + name.len()) + 2).sum();
            assert!(bytes + 1 == data.len()); // no entry was skipped
        }
    }
    for kind in [Kind::Change, Kind::Name, Kind::Entry] {
        assert!(CustomerKey::new(&[1; 32]).open(kind, &[7; 16], 1, data, &mut b).is_none());
    }
});
