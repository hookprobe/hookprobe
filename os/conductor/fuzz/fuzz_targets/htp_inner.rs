// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The contents of a record once it is opened, from the other end of a session: what is read has one
//! encoding, and an IP packet that is read has the length its own header states.
//! Seeds: `48545006`.
#![no_main]
use conductor_fuzz::encoded;
use htp_wire::Inner;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|d: &[u8]| {
    let Ok(i) = Inner::parse(d) else { return };
    assert_eq!(encoded(|b| i.write(b).expect("what was read can be written")), d, "{i:?}");
    if let Inner::Ip(p) = i {
        let stated = if p[0] >> 4 == 4 { usize::from(u16::from_be_bytes([p[2], p[3]])) } else { 40 + usize::from(u16::from_be_bytes([p[4], p[5]])) };
        assert_eq!(stated, p.len(), "an IP packet whose header states another length");
    }
});
