// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a device reads about renewed Shield lists (ADR 0093), from its control plane or from a stick: a statement, the
//! record of a list key, a message of the stream. What is read has one encoding; a day is real; a part lies inside its
//! file; a fetch never takes bytes past the end, and goes on only from where it stands.
//! Seeds: `48545009`, `4854500a`, `4854500b`.
#![no_main]
use conductor_fuzz::encoded;
use htp_wire::renew::{Day, Fetch, File, KeyRecord, Message, Statement, Taken};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    if let Some(s) = Statement::decode(d) {
        assert_eq!(encoded(|b| s.encode(b).expect("what was read can be written")), d, "{s:?}");
        assert!(Day::of(s.number).is_some_and(|n| n <= s.day), "signed before the day of the list");
    }
    if let Some(r) = KeyRecord::decode(d) {
        assert_eq!(r.encode(), d, "{r:?}");
    }
    let Some(m) = Message::decode(d) else { return };
    assert_eq!(encoded(|b| m.encode(b).expect("what was read can be written")), d, "{m:?}");
    let Message::Part { file, number, from, total, bytes } = m else { return };
    assert!(from as usize + bytes.len() <= total as usize && total <= file.most(), "a part outside its file");
    for mut f in [Fetch::newest(), Fetch::of(file, number).expect("the number was read")] {
        match f.take(&m) {
            Taken::Store(at) => {
                assert_eq!((at.start, at.len(), from), (0, bytes.len(), 0), "a fetch that jumped");
                assert_eq!(f.done(), bytes.len() == total as usize);
            }
            Taken::Ignore => assert!(from != 0 || file != File::Statement, "the first part was not taken"),
            Taken::Restart => panic!("nothing was there to start again from"),
        }
    }
});
