// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! A package's rights: whatever is accepted is written back to the same bytes, and stays inside every limit.
use app_rights::{read, write, Kind, LEN};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some(area) = data.first_chunk::<LEN>() else { return };
    if let Ok(r) = read(area) {
        assert_eq!(write(&r).as_ref(), Ok(area));
        for k in Kind::ALL {
            let n = r.get(k);
            assert!(n == 0 || (k.limits().0..=k.limits().1).contains(&n));
        }
        assert!(r.web_kib == 0 || r.service_kib == 0, "never both");
    }
});
