// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Which firmware property requests HBoot's EL2 mailbox proxy passes on for the kernel (pure, host-tested).
//!
//! A property buffer is `[total bytes, 0, tag, value bytes, 0, value words.., 0]`, and the firmware serves EVERY
//! tag up to the end tag. The proxy must therefore judge the whole buffer, not its first tag: a refused tag (the
//! device secret in OTP, an OTP write, a PMIC register other than the clock) placed after an allowed one would
//! otherwise be served. `allowed` accepts exactly the shapes the kernel sends: ONE allowed tag with that tag's
//! exact value length, a zero request code, then the end tag as the last word, and the total size equal to the
//! word count. HBoot checks its OWN copy of the request and gives the firmware that copy, so what was checked is
//! what is served.

/// The largest request, in 32-bit words (HBoot's and the kernel's buffer).
pub const MAX_WORDS: usize = 48;

/// (tag, value length in bytes): exactly the kernel's mailbox operations.
const TAGS: [(u32, u32); 10] = [
    (0x0003_0002, 8),  // GET_CLOCK_RATE
    (0x0003_8002, 12), // SET_CLOCK_RATE
    (0x0002_8001, 8),  // SET_POWER_STATE (Wi-Fi / SDIO)
    (0x0003_0064, 4),  // GET_REBOOT_FLAGS (tryboot)
    (0x0003_8064, 4),  // SET_REBOOT_FLAGS (tryboot)
    (0x0003_0048, 0),  // NOTIFY_REBOOT
    (0x0003_0087, 8),  // GET_RTC_REG (read-only)
    (0x0003_8087, 8),  // SET_RTC_REG: register 0 (the time) only, checked below
    (0x0003_0046, 4),  // GET_THROTTLED (read-only)
    (0x0003_0047, 8),  // GET_CLOCK_MEASURED (read-only)
];
const SET_RTC_REG: u32 = 0x0003_8087;

/// May this whole request go to the firmware? `req` is the complete buffer, already copied out of the kernel's
/// memory. Fails closed on anything it does not recognise.
pub fn allowed(req: &[u32]) -> bool {
    let n = req.len();
    // header (2) + tag, length, code (3) + end tag (1)
    if !(6..=MAX_WORDS).contains(&n) || req[0] as usize != n * 4 || req[1] != 0 {
        return false;
    }
    let (tag, vlen, code) = (req[2], req[3], req[4]);
    let mut want = None;
    let mut i = 0;
    while i < TAGS.len() {
        if TAGS[i].0 == tag {
            want = Some(TAGS[i].1);
        }
        i += 1;
    }
    let Some(want) = want else { return false };
    if vlen != want || code != 0 {
        return false;
    }
    // the value words, then the end tag, and nothing after it: no room for a second tag
    let end = 5 + (vlen as usize).div_ceil(4);
    if end != n - 1 || req[end] != 0 {
        return false;
    }
    // SET_RTC_REG reaches the PMIC's other registers too (the alarm, the backup-cell charger): the time only
    if tag == SET_RTC_REG && req[5] != 0 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every request the kernel's `arch-aarch64/src/mailbox.rs` builds, word for word.
    const KERNEL: [&[u32]; 10] = [
        &[0x24, 0, 0x0003_8002, 12, 0, 3, 2_400_000_000, 0, 0],
        &[0x20, 0, 0x0003_0002, 8, 0, 3, 0, 0],
        &[0x20, 0, 0x0003_0047, 8, 0, 3, 0, 0],
        &[0x1C, 0, 0x0003_0046, 4, 0, 0, 0],
        &[0x1C, 0, 0x0003_0064, 4, 0, 0, 0],
        &[0x1C, 0, 0x0003_8064, 4, 0, 1, 0],
        &[0x20, 0, 0x0003_0087, 8, 0, 0, 0, 0],
        &[0x20, 0, 0x0003_8087, 8, 0, 0, 1_798_000_000, 0],
        &[0x18, 0, 0x0003_0048, 0, 0, 0],
        &[0x20, 0, 0x0002_8001, 8, 0, 0, 3, 0],
    ];

    #[test]
    fn every_kernel_request_passes() {
        for r in KERNEL {
            assert!(allowed(r), "{r:x?}");
        }
    }

    #[test]
    fn a_second_tag_behind_an_allowed_one_is_refused() {
        // GET_CLOCK_RATE, then a read of the private OTP rows
        assert!(!allowed(&[0x40, 0, 0x0003_0002, 8, 0, 3, 0, 0x0003_0081, 16, 0, 0, 2, 0, 0, 0, 0]));
        // GET_CLOCK_RATE, then an OTP write
        assert!(!allowed(&[0x3C, 0, 0x0003_0002, 8, 0, 3, 0, 0x0003_8021, 12, 0, 0, 1, 0, 0, 0]));
        // the time, then the charger register
        assert!(!allowed(&[0x34, 0, 0x0003_8087, 8, 0, 0, 1, 0x0003_8087, 8, 0, 3, 1, 0]));
        // even two allowed tags: the kernel never sends that
        assert!(!allowed(&[0x34, 0, 0x0003_0002, 8, 0, 3, 0, 0x0003_0046, 4, 0, 0, 0, 0]));
    }

    #[test]
    fn tags_off_the_list_are_refused() {
        for tag in [0x0003_0021u32, 0x0003_8021, 0x0003_0081, 0x0003_8081, 0x0001_0004, 0x0003_0030, 0] {
            assert!(!allowed(&[0x20, 0, tag, 8, 0, 0, 0, 0]), "{tag:#x}");
        }
    }

    #[test]
    fn a_wrong_shape_is_refused() {
        assert!(!allowed(&[]));
        assert!(!allowed(&[0x14, 0, 0x0003_0048, 0, 0])); // no end tag
        assert!(!allowed(&[0x20, 0, 0x0003_0002, 8, 0, 3, 0, 1])); // end tag is not zero
        assert!(!allowed(&[0x24, 0, 0x0003_0002, 8, 0, 3, 0, 0])); // size word does not match
        assert!(!allowed(&[0x20, 1, 0x0003_0002, 8, 0, 3, 0, 0])); // not a request
        assert!(!allowed(&[0x20, 0, 0x0003_0002, 8, 4, 3, 0, 0])); // tag code not zero
        assert!(!allowed(&[0x24, 0, 0x0003_0002, 12, 0, 3, 0, 0, 0])); // wrong value length for the tag
        assert!(!allowed(&[0x24, 0, 0x0003_0002, 8, 0, 3, 0, 0, 0])); // a word after the end tag
        assert!(!allowed(&[0x20, 0, 0x0003_0002, 0xFFFF_FFF8, 0, 3, 0, 0])); // a huge length
        assert!(!allowed(&[0xC4; 49])); // longer than the buffer
    }

    #[test]
    fn the_clock_register_only() {
        assert!(allowed(&[0x20, 0, 0x0003_8087, 8, 0, 0, 7, 0]));
        for reg in 1..8u32 {
            assert!(!allowed(&[0x20, 0, 0x0003_8087, 8, 0, reg, 7, 0]));
        }
    }
}
